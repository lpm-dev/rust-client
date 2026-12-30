//! A workspace project an install links to its folder (a member, or the
//! root when it has a name) resolves its own dependencies from its own
//! `node_modules`, which its own install provides. An install of one project
//! installs the projects it links first. A project a package in an install's
//! graph reaches (a registry package's dependency or peer) is linked the
//! same way, and gets its own install once the command's installs finish;
//! its importer in `lpm.lock` records it, so the installs after that put it
//! in place first.

use super::workspace::{WorkspaceMemberIndex, WorkspaceMemberLinks};
use super::{InstallCompletion, InstallOmitPolicy, RecursiveInstallOptions};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::collections::{HashMap, HashSet, VecDeque};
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
    pub(super) skip_root_lifecycle: bool,
    pub(super) resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    pub(super) before_cutoff_nanos: Option<i128>,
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
            skip_root_lifecycle: self.skip_root_lifecycle,
            dedupe_options: None,
            resolution_mode_override: self.resolution_mode_override,
            before_cutoff_nanos: self.before_cutoff_nanos,
            respect_focus: false,
            suppress_phantom_warning: false,
        }
    }
}

/// The root's index in a [`WorkspaceLinkGraph`]; member `i` of the
/// workspace is `i + 1`.
pub(crate) const ROOT: usize = 0;

/// The projects of a workspace, the root and the members, and the projects
/// each one's install links to their folders, found as that install finds
/// them: through its manifest, and through the rows of its `lpm.lock`
/// importer that packages in its graph reach. A project's links are found
/// once, when first asked for.
pub(crate) struct WorkspaceLinkGraph<'w> {
    workspace: &'w lpm_workspace::Workspace,
    paths: Vec<PathBuf>,
    canonical: Vec<PathBuf>,
    /// The projects' directories as the workspace discovered them, which
    /// extraction's links carry, to their projects.
    by_path: HashMap<PathBuf, usize>,
    /// Canonical package and publish directories, to their projects.
    by_dir: HashMap<PathBuf, usize>,
    members: Arc<WorkspaceMemberIndex>,
    omit_policy: InstallOmitPolicy,
    links: Vec<Option<Vec<usize>>>,
    /// The projects each project's importer reaches, found for every
    /// project at once from `lpm.lock`.
    recorded_links: Option<HashMap<usize, Vec<usize>>>,
}

impl<'w> WorkspaceLinkGraph<'w> {
    /// The graph of `workspace` for installs that leave out what
    /// `omit_policy` omits.
    pub(crate) fn new(
        workspace: &'w Arc<lpm_workspace::Workspace>,
        omit_policy: InstallOmitPolicy,
    ) -> Result<Self, LpmError> {
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let members = super::workspace::workspace_member_index(Some(workspace))?;
        let mut paths = Vec::with_capacity(workspace.members.len() + 1);
        paths.push(workspace.root.clone());
        paths.extend(workspace.members.iter().map(|member| member.path.clone()));
        let canonical: Vec<PathBuf> = paths.iter().map(|path| canonicalize(path)).collect();
        let by_path = paths
            .iter()
            .enumerate()
            .map(|(id, path)| (path.clone(), id))
            .collect();
        let mut by_dir = HashMap::with_capacity(paths.len() * 2);
        for (id, dir) in canonical.iter().enumerate() {
            by_dir.insert(dir.clone(), id);
        }
        for member in members.members() {
            if member.source_dir == member.package_dir {
                continue;
            }
            if let Some(&id) = by_dir.get(&canonicalize(&member.package_dir)) {
                by_dir.entry(canonicalize(&member.source_dir)).or_insert(id);
            }
        }
        let project_count = paths.len();
        Ok(Self {
            workspace: workspace.as_ref(),
            paths,
            canonical,
            by_path,
            by_dir,
            members,
            omit_policy,
            links: vec![None; project_count],
            recorded_links: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.paths.len()
    }

    /// The workspace's projects an install can link, indexed.
    pub(super) fn members(&self) -> &WorkspaceMemberIndex {
        &self.members
    }

    /// The project whose package or publish directory is the canonical
    /// `dir`.
    pub(super) fn project_of(&self, dir: &Path) -> Option<usize> {
        self.by_dir.get(dir).copied()
    }

    /// The project whose own directory is the canonical `dir`: the root or
    /// a member the workspace declares, not a member's publish directory.
    fn declared_project_of(&self, dir: &Path) -> Option<usize> {
        self.project_of(dir).filter(|&id| self.canonical[id] == dir)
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
    pub(crate) fn links(&mut self, id: usize) -> &[usize] {
        if self.links[id].is_none() {
            let mut found = self.declared_links(id);
            found.extend_from_slice(self.lockfile_links(id));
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
        self.manifest_links(&self.paths[id], self.package(id))
    }

    /// The projects that `package`, the manifest of the project at `dir`,
    /// links, as its install extracts them.
    fn manifest_links(&self, dir: &Path, package: &lpm_workspace::PackageJson) -> Vec<usize> {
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
            dir,
            package,
            &mut deps,
            Some(self.workspace),
            &self.members,
            self.omit_policy,
            true,
        )
        else {
            return Vec::new();
        };
        if self.omit_policy.dev {
            super::workspace::leave_out_dev_member_links(package, &mut member_deps);
        }
        member_deps.extend(own_peers.links);
        if self.omit_policy.optional {
            super::workspace::filter_optional_workspace_member_links(&mut member_deps);
        }
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        member_deps
            .iter()
            .filter_map(|member| {
                self.by_path
                    .get(&member.package_dir)
                    .copied()
                    .or_else(|| self.project_of(&canonicalize(&member.package_dir)))
            })
            .collect()
    }

    /// The projects packages in `id`'s graph reach, as its importer in
    /// `lpm.lock` records them.
    fn lockfile_links(&mut self, id: usize) -> &[usize] {
        if self.recorded_links.is_none() {
            self.recorded_links = Some(self.read_recorded_links());
        }
        self.recorded_links
            .as_ref()
            .and_then(|recorded| recorded.get(&id))
            .map_or(&[], Vec::as_slice)
    }

    /// For each project whose importer in `lpm.lock` holds a row for a
    /// project's folder, the projects such rows name that its install still
    /// reaches. Most lockfiles hold no such row, which one pass over the
    /// rows finds; only the importers holding one are walked.
    fn read_recorded_links(&self) -> HashMap<usize, Vec<usize>> {
        let root = &self.workspace.root;
        let mut found = HashMap::new();
        let Ok(union) =
            lpm_lockfile::Lockfile::read_shared(&root.join(lpm_lockfile::LOCKFILE_NAME))
        else {
            return found;
        };
        // Without instance ids the rows don't say which dependency reaches
        // them; the next install records them with ids.
        if union.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            return found;
        }
        let context = || RecordedLockfile {
            union: &union,
            global_auto_install_peers: lpm_cli_config::GlobalConfig::load_checked()
                .ok()
                .and_then(|config| config.get_bool("auto-install-peers")),
            omit_policy: self.omit_policy,
            root_providers: std::cell::OnceCell::new(),
        };
        if !union.has_workspace_projections() {
            if union.packages.iter().any(|row| local_folder(row).is_some()) {
                let reached = self.reached_projects(
                    ROOT,
                    union.importers.get("."),
                    &context(),
                    &union.root_resolutions,
                    &union.ambient_peer_installs,
                    union.packages.iter(),
                );
                if !reached.is_empty() {
                    found.insert(ROOT, reached);
                }
            }
            return found;
        }
        let folder_rows: HashSet<&str> = union
            .workspace_packages
            .iter()
            .filter(|(_, row)| local_folder(row).is_some())
            .map(|(key, _)| key.as_str())
            .collect();
        if folder_rows.is_empty() {
            return found;
        }
        let context = context();
        let project_by_importer: HashMap<String, usize> = (0..self.len())
            .filter_map(|id| {
                let importer =
                    super::workspace_lockfile::importer_key(root, &self.paths[id]).ok()?;
                Some((importer, id))
            })
            .collect();
        for (importer, snapshot) in &union.importers {
            if !snapshot
                .locked_packages
                .iter()
                .any(|key| folder_rows.contains(key.as_str()))
            {
                continue;
            }
            let Some(&id) = project_by_importer.get(importer) else {
                continue;
            };
            let reached = self.reached_projects(
                id,
                Some(snapshot),
                &context,
                &snapshot.root_resolutions,
                &snapshot.ambient_peer_installs,
                snapshot
                    .locked_packages
                    .iter()
                    .filter_map(|key| union.workspace_packages.get(key)),
            );
            if !reached.is_empty() {
                found.insert(id, reached);
            }
        }
        found
    }

    /// The projects whose folders the rows of `id`'s importer name, reached
    /// from the root resolutions of the dependencies its manifest still
    /// declares as `recorded` records them and its install keeps, through
    /// the dependencies and peers the install keeps (with optional
    /// dependencies left out, what a required edge reaches stays, as the
    /// install keeps it). None when the overrides or resolutions the importer
    /// was resolved with have changed, and no `catalog:` dependency counts once
    /// the catalogs have: those can move a dependency off what the rows
    /// record. No peer edge counts once the peer rules, the peer auto-install
    /// setting or the workspace root's peer providers have: those decide only
    /// which peers resolve. A folder row counts only while its project still
    /// has the recorded name and version.
    fn reached_projects<'l>(
        &self,
        id: usize,
        recorded: Option<&'l lpm_lockfile::ImporterSnapshot>,
        context: &RecordedLockfile<'_>,
        root_resolutions: &lpm_lockfile::RootResolutions,
        ambient_peer_installs: &[String],
        rows: impl Iterator<Item = &'l lpm_lockfile::LockedPackage>,
    ) -> Vec<usize> {
        let package = self.package(id);
        let mut peers_hold = true;
        let catalogs_changed = match recorded {
            Some(recorded) => {
                let Some(current) = self.resolution_settings(id) else {
                    return Vec::new();
                };
                if !same_entries(&recorded.lpm_overrides, &current.lpm_overrides)
                    || !same_entries(&recorded.overrides, &current.overrides)
                    || !same_entries(&recorded.resolutions, &current.resolutions)
                    || !same_entries(&recorded.pnpm_overrides, &current.pnpm_overrides)
                    || recorded.package_extensions_fingerprint
                        != current.package_extensions_fingerprint
                {
                    return Vec::new();
                }
                let auto_install_peers = package
                    .lpm
                    .as_ref()
                    .and_then(|lpm| lpm.auto_install_peers)
                    .or_else(|| {
                        self.workspace
                            .root_package
                            .lpm
                            .as_ref()
                            .and_then(|lpm| lpm.auto_install_peers)
                    })
                    .or(context.global_auto_install_peers)
                    .unwrap_or(true);
                peers_hold = recorded.auto_install_peers == Some(auto_install_peers)
                    && recorded.peer_dependency_rules_fingerprint
                        == super::validation::peer_rules_fingerprint(package)
                    && recorded
                        .workspace_root_peer_providers_fingerprint
                        .as_deref()
                        .is_none_or(|recorded| {
                            context
                                .root_providers(&self.workspace.root, recorded)
                                .as_deref()
                                == Some(recorded)
                        });
                recorded.catalogs.len() != current.catalogs.len()
                    || recorded.catalogs.iter().any(|(name, entries)| {
                        current
                            .catalogs
                            .get(name)
                            .is_none_or(|current| !same_entries(entries, current))
                    })
            }
            None => false,
        };
        let by_instance: HashMap<lpm_common::PackageInstanceId, &lpm_lockfile::LockedPackage> =
            rows.filter_map(|row| Some((row.instance_id?, row)))
                .collect();
        let omit = self.omit_policy;
        // One spec per name, as the install takes it: an optional
        // dependency's, then a dependency's, then a dev dependency's. Own
        // peers are no roots: a registry one is never installed for itself,
        // and a member one is a declared link.
        let current_spec = |name: &str| -> Option<&str> {
            if let Some(spec) = package.optional_dependencies.get(name) {
                return (!omit.optional).then_some(spec.as_str());
            }
            if let Some(spec) = package.dependencies.get(name) {
                return Some(spec);
            }
            package
                .dev_dependencies
                .get(name)
                .filter(|_| !omit.dev)
                .map(String::as_str)
        };
        let recorded_spec = |recorded: &'l lpm_lockfile::ImporterSnapshot, name: &str| {
            recorded
                .optional_dependencies
                .get(name)
                .or_else(|| recorded.dependencies.get(name))
                .or_else(|| recorded.dev_dependencies.get(name))
                .map(String::as_str)
        };
        let kept = |name: &str| {
            current_spec(name).is_some_and(|spec| {
                recorded.is_none_or(|recorded| recorded_spec(recorded, name) == Some(spec))
                    && !(catalogs_changed && spec.starts_with("catalog:"))
            })
        };
        let lockfile_version = context.union.metadata.lockfile_version;
        let slots = |row: &'l lpm_lockfile::LockedPackage| {
            super::lockfile::recorded_optional_dependency_slots(row, lockfile_version)
        };
        // With optional dependencies left out, a required edge keeps the row
        // it reaches even when that row is optional; an optional row whose
        // slots aren't recorded then keeps every dependency (`promoted`).
        // A peer the install placed at the importer's root, which it keeps
        // although optional: the instance the root links under a name the
        // manifest doesn't declare.
        let ambient_instances: HashSet<lpm_common::PackageInstanceId> = if omit.optional {
            ambient_peer_installs
                .iter()
                .filter(|name| {
                    !package.dependencies.contains_key(name.as_str())
                        && !package.optional_dependencies.contains_key(name.as_str())
                        && !package.dev_dependencies.contains_key(name.as_str())
                })
                .filter_map(|name| root_resolutions.get(name)?.instance_id)
                .collect()
        } else {
            HashSet::new()
        };
        let ambient_peer = |row: &lpm_lockfile::LockedPackage| {
            row.instance_id
                .is_some_and(|instance| ambient_instances.contains(&instance))
        };
        let mut promoted_by_instance: HashMap<lpm_common::PackageInstanceId, bool> = HashMap::new();
        let mut pending: Vec<(&lpm_lockfile::LockedPackage, bool)> = Vec::new();
        let mut reach =
            |row: &'l lpm_lockfile::LockedPackage,
             promoted: bool,
             pending: &mut Vec<(&'l lpm_lockfile::LockedPackage, bool)>| {
                let Some(instance) = row.instance_id else {
                    return;
                };
                match promoted_by_instance.entry(instance) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(promoted);
                        pending.push((row, promoted));
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        if promoted && !*entry.get() {
                            entry.insert(true);
                            pending.push((row, true));
                        }
                    }
                }
            };
        for (_, root) in root_resolutions.iter().filter(|(name, _)| kept(name)) {
            if let Some(row) = root.instance_id.and_then(|id| by_instance.get(&id)) {
                reach(row, false, &mut pending);
            }
        }
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let mut reached = Vec::new();
        while let Some((row, promoted)) = pending.pop() {
            if let Some(folder) = local_folder(row)
                && let Some(project) = self.project_of(&canonicalize(&self.paths[id].join(folder)))
                && self.package(project).name.as_deref() == Some(row.name.as_str())
                && self.package(project).workspace_version() == row.version
            {
                reached.push(project);
            }
            let row_slots = omit.optional.then(|| slots(row));
            for (local, target) in &row.dependency_targets {
                let Some(next) = by_instance.get(target).copied() else {
                    continue;
                };
                let promote = match row_slots {
                    None => false,
                    Some(Some(row_slots)) => {
                        if row_slots.binary_search(local).is_ok() {
                            continue;
                        }
                        next.optional && slots(next).is_none()
                    }
                    Some(None) => {
                        if next.optional && !promoted && !ambient_peer(next) {
                            continue;
                        }
                        next.optional && slots(next).is_none()
                    }
                };
                reach(next, promote, &mut pending);
            }
            if !peers_hold {
                continue;
            }
            // The install keeps an optional peer's provider unless it omits
            // optional dependencies.
            for (local, target) in &row.peer_targets {
                if omit.optional
                    && row
                        .peer_edges
                        .iter()
                        .any(|edge| edge.optional && edge.local_name == *local)
                {
                    continue;
                }
                if let Some(next) = by_instance.get(target).copied() {
                    reach(
                        next,
                        omit.optional && next.optional && slots(next).is_none(),
                        &mut pending,
                    );
                }
            }
        }
        reached
    }

    /// The catalogs, overrides and resolutions the install of `id` resolves
    /// its dependencies with now, as its importer snapshot records them;
    /// `None` when the overrides don't resolve, which the install itself
    /// reports.
    fn resolution_settings(&self, id: usize) -> Option<ResolutionSettings<'w>> {
        let mut catalog_resolutions = Vec::new();
        let state = super::prepare_override_resolution_state_with_warnings(
            super::OverrideResolutionInput {
                package: self.package(id),
                workspace_root: Some(&self.workspace.root_package),
                workspace: Some(self.workspace),
                project_dir: Some(self.path(id)),
                catalog_resolutions: &mut catalog_resolutions,
            },
            false,
        )
        .ok()?;
        Some(ResolutionSettings {
            lpm_overrides: state.lpm_overrides,
            overrides: state.overrides.into_owned(),
            resolutions: state.resolutions.into_owned(),
            pnpm_overrides: state.pnpm_overrides.into_owned(),
            package_extensions_fingerprint: state
                .package_extensions
                .fingerprint()
                .map(str::to_string),
            // The catalogs overrides resolve against: the root's.
            catalogs: &self.workspace.root_package.catalogs,
        })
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

/// How the install of the project at `project_dir`, whose manifest is
/// `package`, installs the workspace projects it depends on or peers on:
/// the links, and the members it copies (see
/// [`super::workspace::MemberCopies`]). `None` outside a workspace or when
/// the manifest's workspace references can't be read.
fn workspace_dependency_links(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
) -> Option<(
    Vec<super::workspace::WorkspaceMemberLink>,
    Vec<super::workspace::WorkspaceMemberLink>,
)> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()?;
    let members = super::workspace::workspace_member_index(Some(&workspace)).ok()?;
    let mut deps = super::manifest::manifest_install_deps(package);
    let WorkspaceMemberLinks {
        mut member_deps,
        mut own_peers,
        ..
    } = super::workspace::extract_workspace_member_links(
        project_dir,
        package,
        &mut deps,
        Some(&*workspace),
        &members,
        InstallOmitPolicy::default(),
        true,
    )
    .ok()?;
    let copies = if lpm_store::StoreVersion::from_env().uses_virtual_store() {
        super::workspace::take_member_copies(
            project_dir,
            package,
            &workspace,
            &members,
            &mut member_deps,
            &mut own_peers,
        )
        .direct
    } else {
        Vec::new()
    };
    member_deps.extend(own_peers.links);
    Some((member_deps, copies))
}

/// The local names under which the install of the project at
/// `project_dir`, whose manifest is `package`, links workspace projects to
/// their folders: its lockfile keeps no row for them. A member it copies
/// keeps its row.
pub fn workspace_linked_dependency_names(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
) -> HashSet<String> {
    workspace_dependency_links(project_dir, package)
        .map(|(linked, _)| linked.into_iter().map(|member| member.link_name).collect())
        .unwrap_or_default()
}

/// The workspace members the install of the project at `project_dir`,
/// whose manifest is `package`, copies as peers no dependency declares, by
/// the names it peers on them: like its dependencies, roots of its lockfile
/// graph.
pub fn copied_workspace_peer_names(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
) -> HashSet<String> {
    if package.peer_dependencies.is_empty() {
        return HashSet::new();
    }
    let declared = |name: &str| {
        package.dependencies.contains_key(name)
            || package.dev_dependencies.contains_key(name)
            || package.optional_dependencies.contains_key(name)
    };
    workspace_dependency_links(project_dir, package)
        .map(|(_, copied)| {
            copied
                .into_iter()
                .map(|member| member.link_name)
                .filter(|name| package.peer_dependencies.contains_key(name) && !declared(name))
                .collect()
        })
        .unwrap_or_default()
}

/// The workspace lockfile the recorded links come from, and what reading
/// them needs besides each importer's own record.
struct RecordedLockfile<'u> {
    union: &'u lpm_lockfile::Lockfile,
    global_auto_install_peers: Option<bool>,
    omit_policy: InstallOmitPolicy,
    /// The workspace root's peer providers now, as a member's importer
    /// records them; found once, when an importer records any.
    root_providers:
        std::cell::OnceCell<Option<super::workspace_resolution::RootProviderFingerprintSource>>,
}

impl RecordedLockfile<'_> {
    fn root_providers(&self, root: &Path, locked_fingerprint: &str) -> Option<Arc<str>> {
        self.root_providers
            .get_or_init(|| {
                let projection = self.union.project_importer(".").ok()?;
                super::workspace_resolution::root_provider_fingerprint_source_from_projection(
                    root,
                    &projection,
                    self.omit_policy,
                )
            })
            .as_ref()
            .map(|source| source.fingerprint_matching(Some(locked_fingerprint)))
    }
}

/// What an importer's dependencies resolve with besides their specs.
struct ResolutionSettings<'w> {
    lpm_overrides: HashMap<String, String>,
    overrides: HashMap<String, String>,
    resolutions: HashMap<String, String>,
    pnpm_overrides: HashMap<String, String>,
    package_extensions_fingerprint: Option<String>,
    catalogs: &'w HashMap<String, HashMap<String, String>>,
}

/// Whether `recorded` and `current` hold the same entries.
fn same_entries(
    recorded: &std::collections::BTreeMap<String, String>,
    current: &HashMap<String, String>,
) -> bool {
    recorded.len() == current.len()
        && recorded
            .iter()
            .all(|(key, value)| current.get(key) == Some(value))
}

/// The folder a lockfile row names, relative to its importer's.
fn local_folder(row: &lpm_lockfile::LockedPackage) -> Option<&str> {
    let source = row.source.as_deref()?;
    source
        .strip_prefix("directory+")
        .or_else(|| source.strip_prefix("link+"))
}

/// The projects, canonical, with the omit policy their check used, whose
/// frozen preflight passed in this command and whose `pnpm:devPreinstall`
/// hasn't run since.
static FROZEN_PREFLIGHT_PASSED: std::sync::LazyLock<
    std::sync::Mutex<Vec<(PathBuf, InstallOmitPolicy)>>,
> = std::sync::LazyLock::new(Default::default);

/// Forgets that the frozen preflight passed for the project at
/// `project_dir`, once its `pnpm:devPreinstall` ran and may have changed
/// its manifest, so the next check reads it again.
pub fn forget_frozen_member_preflight(project_dir: &Path) {
    let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    FROZEN_PREFLIGHT_PASSED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(passed, _)| *passed != project);
}

/// Whether `workspace` has a lockfile: its `lpm.lock`, or a member's older
/// one a migration would merge.
fn workspace_has_lockfile(workspace: &lpm_workspace::Workspace) -> bool {
    workspace.root.join(lpm_lockfile::LOCKFILE_NAME).is_file()
        || workspace
            .members
            .iter()
            .any(|member| member.path.join(lpm_lockfile::LOCKFILE_NAME).is_file())
}

/// Where the project at `project_dir` stands to the workspace around it.
enum ProjectPlace {
    /// No workspace holds it.
    Standalone,
    /// A workspace's folder holds it, but the workspace doesn't declare it,
    /// as with a member's publish directory. It installs on its own.
    Undeclared,
    /// It is the root, or a member the workspace declares.
    Declared(PathBuf),
}

/// Where the project at `project_dir` stands, decided as an install
/// transaction decides it: from the root manifest's globs, without reading
/// the members' manifests.
fn place_of_project(project_dir: &Path) -> Result<ProjectPlace, LpmError> {
    let workspace_error = |error: lpm_workspace::WorkspaceError| {
        LpmError::Workspace(format!("workspace discovery failed: {error}"))
    };
    Ok(
        match crate::workspace_discovery_cache::find_project_workspace(project_dir)
            .map_err(workspace_error)?
        {
            None => ProjectPlace::Standalone,
            Some(workspace) if workspace.declared => ProjectPlace::Declared(workspace.root),
            Some(_) => ProjectPlace::Undeclared,
        },
    )
}

/// The workspace projects that the folder at `project_dir`, which the
/// workspace doesn't declare, links through its own manifest, with the
/// projects those link. None of the links of the member whose folder holds
/// it, which the graph reads a publish directory as.
fn undeclared_folder_links(graph: &mut WorkspaceLinkGraph<'_>, project_dir: &Path) -> Vec<usize> {
    let Ok(package) = lpm_workspace::read_package_json(&project_dir.join("package.json")) else {
        return Vec::new();
    };
    let mut projects = graph.manifest_links(project_dir, &package);
    let reached = graph.closure(&projects);
    projects.extend(reached);
    projects.sort_unstable();
    projects.dedup();
    projects
}

/// Refuses package specs in CI when `Auto` freezes the install they would
/// change. In a workspace, they change the workspace whose root is the
/// nearest above `project_dir` and holds it, as the routing and the install
/// transaction pick it (`find_workspace_root`), whichever of its projects
/// `-w`, `--filter` or the folder selects. Its installs are frozen when it
/// has a lockfile, as a recursive install decides. Outside a workspace,
/// they change the project at `project_dir`, frozen when it has a lockfile,
/// as its install decides.
pub fn refuse_package_specs_when_frozen(project_dir: &Path) -> Result<(), LpmError> {
    if package_changes_frozen(project_dir)? {
        return Err(LpmError::Lockfile(
            "frozen installs do not accept package specs. Run `lpm install` locally to update package.json and lpm.lock, or pass --no-frozen-lockfile for a mutable install."
                .into(),
        ));
    }
    Ok(())
}

pub fn package_changes_frozen(project_dir: &Path) -> Result<bool, LpmError> {
    let workspace_error = |error: lpm_workspace::WorkspaceError| {
        LpmError::Workspace(format!("workspace discovery failed: {error}"))
    };
    Ok(
        match crate::workspace_discovery_cache::find_workspace_root(project_dir)
            .map_err(workspace_error)?
        {
            Some(root) => workspace_freezes_package_specs(&root, project_dir)?,
            None => {
                super::workspace_lockfile::exists(&project_dir.join(lpm_lockfile::LOCKFILE_NAME))
            }
        },
    )
}

/// Whether `Auto` freezes, in CI, the installs of the workspace at `root`,
/// which holds `project_dir`. Its own lockfile settles it without reading
/// the members' manifests. Otherwise the workspace is discovered from
/// `project_dir`, as the routing discovers it, and a discovery error there
/// fails here, before anything is authorized.
fn workspace_freezes_package_specs(root: &Path, project_dir: &Path) -> Result<bool, LpmError> {
    if let Some(decided) = super::workspace_lockfile::recorded_auto_frozen(root) {
        return Ok(decided);
    }
    let has_lockfile = root.join(lpm_lockfile::LOCKFILE_NAME).is_file()
        || crate::workspace_discovery_cache::discover_workspace(project_dir)
            .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?
            .is_some_and(|workspace| workspace_has_lockfile(&workspace));
    Ok(super::workspace_lockfile::decide_auto_frozen(
        root,
        has_lockfile,
    ))
}

/// Whether an install in `frozen_lockfile` mode can be frozen here: always
/// with `Always`, in CI with `Auto`, and never inside a workspace lockfile
/// transaction, which decides for itself.
fn frozen_can_apply(frozen_lockfile: super::FrozenLockfileMode) -> bool {
    let can_apply = match frozen_lockfile {
        super::FrozenLockfileMode::Always => true,
        super::FrozenLockfileMode::Never => false,
        super::FrozenLockfileMode::Auto => super::install_running_in_ci(),
    };
    can_apply
        && !super::workspace_lockfile::active()
        && !super::workspace_lockfile::mutation_active()
}

/// The install a frozen preflight runs before.
#[derive(Clone, Copy, Debug)]
pub struct FrozenPreflight {
    pub frozen_lockfile: super::FrozenLockfileMode,
    pub omit_policy: InstallOmitPolicy,
    /// `--force`, which a frozen install refuses.
    pub force: bool,
    /// Whether the project's own `pnpm:devPreinstall` runs after the check.
    /// The command's first check, made before that hook, knows.
    pub dev_preinstall_follows: bool,
    pub resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
}

/// Before any lifecycle hook of a frozen install of the workspace project at
/// `project_dir` outside a recursive install, checks what a recursive
/// install checks for its targets, for the project and every workspace
/// project it links: `lpm.lock` needs no migration and holds each of them
/// with a manifest that matches. Without this, the project's
/// `pnpm:devPreinstall` and the installs of the projects it links, with
/// their hooks, would run before the frozen install refused the lockfile.
///
/// `Auto` freezes the install in CI when the workspace has a lockfile, as a
/// recursive install does. The command decides that once, here, before the
/// members the project links install and could write the workspace's first
/// lockfile. Outside CI, `Auto` and `Never` return before any file is read.
///
/// A project no workspace declares is checked here only when its own
/// `pnpm:devPreinstall` follows: its lockfile, and for a folder inside a
/// workspace the projects it links. Without that hook, its install makes
/// the same checks first, and checks its lockfile before the projects it
/// links install (see `install_workspace_dependency_members`).
pub fn validate_frozen_member_install<'fut>(
    project_dir: &'fut Path,
    preflight: FrozenPreflight,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let FrozenPreflight {
            frozen_lockfile,
            omit_policy,
            force,
            dev_preinstall_follows,
            resolution_mode_override,
        } = preflight;
        if !frozen_can_apply(frozen_lockfile) || super::workspace::in_recursive_install() {
            return Ok(());
        }
        let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
        if FROZEN_PREFLIGHT_PASSED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(passed, policy)| *passed == project && *policy == omit_policy)
        {
            return Ok(());
        }
        let passed = || {
            FROZEN_PREFLIGHT_PASSED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((project.clone(), omit_policy));
        };
        // A project no workspace declares installs on its own, against its own
        // lockfile.
        let root = match place_of_project(project_dir)? {
            ProjectPlace::Declared(root) => root,
            ProjectPlace::Standalone => {
                if dev_preinstall_follows {
                    validate_frozen_project_install(
                        project_dir,
                        frozen_lockfile,
                        force,
                        None,
                        resolution_mode_override,
                    )?;
                }
                passed();
                return Ok(());
            }
            ProjectPlace::Undeclared => {
                if dev_preinstall_follows {
                    // The workspace as the folder's install finds it: for its
                    // overrides and catalogs, and for the projects the folder
                    // links, which install after its hook.
                    let workspace =
                        crate::workspace_discovery_cache::discover_workspace(project_dir)
                            .ok()
                            .flatten();
                    validate_frozen_project_install(
                        project_dir,
                        frozen_lockfile,
                        force,
                        workspace.as_deref(),
                        resolution_mode_override,
                    )?;
                    if let Some(workspace) = workspace {
                        validate_frozen_folder_links(
                            project_dir,
                            &workspace,
                            frozen_lockfile,
                            omit_policy,
                            force,
                            resolution_mode_override,
                        )
                        .await?;
                    }
                }
                passed();
                return Ok(());
            }
        };
        // The command already decided that `Auto` leaves this workspace's
        // installs mutable.
        if frozen_lockfile == super::FrozenLockfileMode::Auto
            && super::workspace_lockfile::recorded_auto_frozen(&root) == Some(false)
        {
            return Ok(());
        }
        // A workspace that fails discovery fails its member's install later too;
        // say so before any hook runs.
        let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
        else {
            return Ok(());
        };
        if frozen_lockfile == super::FrozenLockfileMode::Auto
            && !super::workspace_lockfile::decide_auto_frozen(
                &workspace.root,
                workspace_has_lockfile(&workspace),
            )
        {
            return Ok(());
        }
        if force {
            return Err(super::validation::frozen_force_refusal());
        }
        let projects = crate::workspace_discovery_cache::scope_discovery(
            project_dir,
            Some(Arc::clone(&workspace)),
            async {
                let mut graph = WorkspaceLinkGraph::new(&workspace, omit_policy)?;
                let Some(id) = graph.project_of(&project) else {
                    return Ok::<_, LpmError>(Vec::new());
                };
                let mut projects = vec![id];
                projects.extend(graph.closure(&[id]));
                Ok(projects)
            },
        )
        .await?;
        if projects.is_empty() {
            return Ok(());
        }
        let targets: Vec<(&Path, &lpm_workspace::PackageJson)> = projects
            .into_iter()
            .map(|id| match id.checked_sub(1) {
                None => (workspace.root.as_path(), &workspace.root_package),
                Some(member) => {
                    let member = &workspace.members[member];
                    (member.path.as_path(), &member.package)
                }
            })
            .collect();
        super::workspace_lockfile::validate_frozen_preflight_for_projects(
            &workspace,
            &targets,
            resolution_mode_override,
        )?;
        FROZEN_PREFLIGHT_PASSED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((project, omit_policy));
        Ok(())
    })
}

/// Before any lifecycle hook of a frozen install of a project no workspace
/// declares, checks what its install checks first: `lpm.lock` can be read
/// and holds the project's manifest as it stands. Without this, the
/// project's `pnpm:devPreinstall` would run before the install refused the
/// lockfile. `Auto` freezes such a project in CI only when it has a
/// lockfile.
/// `workspace` is the workspace the project's install finds, whose root
/// overrides and catalogs it inherits.
fn validate_frozen_project_install(
    project_dir: &Path,
    frozen_lockfile: super::FrozenLockfileMode,
    force: bool,
    workspace: Option<&lpm_workspace::Workspace>,
    resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
) -> Result<(), LpmError> {
    let lockfile_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    if frozen_lockfile == super::FrozenLockfileMode::Auto
        && !super::workspace_lockfile::exists(&lockfile_path)
    {
        return Ok(());
    }
    // A manifest or global config the install can't read fails the install
    // itself, with its own message.
    let Ok(mut package) = lpm_workspace::read_package_json(&project_dir.join("package.json"))
    else {
        return Ok(());
    };
    if workspace.is_none()
        && lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
            project_dir,
            &mut package,
        )
        .is_err()
    {
        return Ok(());
    }
    let Ok(global_config) = lpm_cli_config::GlobalConfig::load_checked() else {
        return Ok(());
    };
    // In the install's order: a lockfile it can't read, the patch records,
    // `--force`, then the manifest the lockfile holds.
    let lockfile = match super::workspace_lockfile::read_metadata_shared(&lockfile_path) {
        Ok(lockfile) => lockfile,
        Err(error) => {
            // A lockfile `lpm migrate` wrote says how to recover it, as the
            // install does.
            super::LockedIntegrities::detect(project_dir)?;
            return Err(super::validation::unreadable_frozen_lockfile(
                &lockfile_path,
                &error,
            ));
        }
    };
    let resolution_mode = crate::resolution_mode_config::resolve_resolution_mode(
        project_dir,
        Some(&package),
        workspace.map(|ws| ws.root.as_path()),
        resolution_mode_override,
        Some(&global_config),
    )?;
    super::validation::frozen_install_accepts_lockfile_and_force(
        project_dir,
        &lockfile_path,
        &package,
        workspace,
        &lockfile,
        super::setup::resolve_auto_install_peers_with_workspace_root(
            &package,
            workspace.map(|ws| &ws.root_package),
            &global_config,
        ),
        resolution_mode,
        force,
    )
}

/// Before the hook of a frozen install of the folder at `project_dir`, which
/// `workspace` doesn't declare: what the install of the projects the folder
/// links will check first, against the workspace's lockfile. Under `Auto`,
/// the workspace's own decision freezes them.
async fn validate_frozen_folder_links(
    project_dir: &Path,
    workspace: &Arc<lpm_workspace::Workspace>,
    frozen_lockfile: super::FrozenLockfileMode,
    omit_policy: InstallOmitPolicy,
    force: bool,
    resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
) -> Result<(), LpmError> {
    if frozen_lockfile == super::FrozenLockfileMode::Auto
        && !super::workspace_lockfile::decide_auto_frozen(
            &workspace.root,
            workspace_has_lockfile(workspace),
        )
    {
        return Ok(());
    }
    let projects = crate::workspace_discovery_cache::scope_discovery(
        project_dir,
        Some(Arc::clone(workspace)),
        async {
            let mut graph = WorkspaceLinkGraph::new(workspace, omit_policy)?;
            Ok::<_, LpmError>(undeclared_folder_links(&mut graph, project_dir))
        },
    )
    .await?;
    if projects.is_empty() {
        return Ok(());
    }
    // Their frozen install refuses `--force`.
    if force {
        return Err(super::validation::frozen_force_refusal());
    }
    let targets: Vec<(&Path, &lpm_workspace::PackageJson)> = projects
        .into_iter()
        .map(|id| match id.checked_sub(1) {
            None => (workspace.root.as_path(), &workspace.root_package),
            Some(member) => {
                let member = &workspace.members[member];
                (member.path.as_path(), &member.package)
            }
        })
        .collect();
    super::workspace_lockfile::validate_frozen_preflight_for_projects(
        workspace,
        &targets,
        resolution_mode_override,
    )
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
    let (dirs, declared) = crate::workspace_discovery_cache::scope_discovery(
        project_dir,
        Some(Arc::clone(&workspace)),
        async {
            let mut graph = WorkspaceLinkGraph::new(&workspace, omit_policy)?;
            let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
            let declared = graph.declared_project_of(&project);
            let projects = match declared {
                Some(id) => graph.closure(&[id]),
                // A folder the workspace doesn't declare, such as a member's
                // publish directory, installs on its own.
                None => undeclared_folder_links(&mut graph, project_dir),
            };
            let dirs: Vec<PathBuf> = projects
                .into_iter()
                .map(|id| graph.path(id).to_path_buf())
                .collect();
            Ok::<_, LpmError>((dirs, declared.is_some()))
        },
    )
    .await?;
    // The projects a folder the workspace doesn't declare links run their
    // hooks as they install: a frozen install that can't keep the folder's
    // own lockfile refuses it first.
    if !declared && !dirs.is_empty() && frozen_can_apply(options.frozen_lockfile) {
        validate_frozen_project_install(
            project_dir,
            options.frozen_lockfile,
            options.force,
            Some(&workspace),
            options.resolution_mode_override,
        )?;
    }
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

#[cfg(test)]
mod frozen_preflight_tests {
    use super::*;

    #[tokio::test]
    async fn a_standalone_project_is_checked_only_before_its_own_dev_preinstall() {
        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let project = || {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("package.json"),
                r#"{ "name": "standalone", "version": "1.0.0" }"#,
            )
            .unwrap();
            std::fs::write(
                dir.path().join(lpm_lockfile::LOCKFILE_NAME),
                "not a lockfile",
            )
            .unwrap();
            dir
        };
        let preflight = |dev_preinstall_follows| FrozenPreflight {
            frozen_lockfile: super::super::FrozenLockfileMode::Always,
            omit_policy: InstallOmitPolicy::default(),
            force: false,
            dev_preinstall_follows,
            resolution_mode_override: None,
        };

        // Without a hook in between, the install's own first check reads
        // the lockfile.
        let without_hook = project();
        validate_frozen_member_install(without_hook.path(), preflight(false))
            .await
            .unwrap();
        let with_hook = project();
        let error = validate_frozen_member_install(with_hook.path(), preflight(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Frozen lockfile mismatch"), "{error}");
    }

    #[tokio::test]
    async fn a_local_install_reads_no_workspace_for_the_frozen_preflight() {
        let _env = crate::test_env::ScopedEnv::update(
            ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"].map(|key| (key, None)),
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{ "name": "ws", "private": true, "workspaces": ["packages/*"] }"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("packages/app")).unwrap();
        std::fs::write(
            dir.path().join("packages/app/package.json"),
            r#"{ "name": "app", "version": "1.0.0" }"#,
        )
        .unwrap();
        let before = crate::workspace_discovery_cache::unscoped_discoveries();

        for mode in [
            super::super::FrozenLockfileMode::Auto,
            super::super::FrozenLockfileMode::Never,
        ] {
            validate_frozen_member_install(
                &dir.path().join("packages/app"),
                FrozenPreflight {
                    frozen_lockfile: mode,
                    omit_policy: InstallOmitPolicy::default(),
                    force: false,
                    dev_preinstall_follows: false,
                    resolution_mode_override: None,
                },
            )
            .await
            .unwrap();
        }

        assert_eq!(
            crate::workspace_discovery_cache::unscoped_discoveries(),
            before,
            "an install that can't be frozen discovers no workspace"
        );
    }

    #[tokio::test]
    async fn a_ci_install_of_an_unlocked_workspace_discovers_it_once() {
        let _env = crate::test_env::ScopedEnv::update(
            ["GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"]
                .map(|key| (key, None))
                .into_iter()
                .chain([("CI", Some(std::ffi::OsString::from("true")))]),
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{ "name": "ws", "private": true, "workspaces": ["packages/*"] }"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("packages/app")).unwrap();
        std::fs::write(
            dir.path().join("packages/app/package.json"),
            r#"{ "name": "app", "version": "1.0.0" }"#,
        )
        .unwrap();
        let standalone = tempfile::tempdir().unwrap();
        std::fs::write(
            standalone.path().join("package.json"),
            r#"{ "name": "alone", "version": "1.0.0" }"#,
        )
        .unwrap();
        let before = crate::workspace_discovery_cache::unscoped_discoveries();

        // The dispatcher checks first, then the install itself.
        for _ in 0..2 {
            for project in [
                dir.path().join("packages/app"),
                standalone.path().to_path_buf(),
            ] {
                validate_frozen_member_install(
                    &project,
                    FrozenPreflight {
                        frozen_lockfile: super::super::FrozenLockfileMode::Auto,
                        omit_policy: InstallOmitPolicy::default(),
                        force: false,
                        dev_preinstall_follows: false,
                        resolution_mode_override: None,
                    },
                )
                .await
                .unwrap();
            }
        }

        assert_eq!(
            crate::workspace_discovery_cache::unscoped_discoveries(),
            before + 1,
            "the second check reuses the decision that the workspace stays mutable"
        );
        assert!(
            FROZEN_PREFLIGHT_PASSED
                .lock()
                .unwrap()
                .iter()
                .any(|(passed, _)| *passed
                    == crate::workspace_discovery_cache::canonicalize_or_original(
                        standalone.path()
                    )),
            "a project outside any workspace is checked once"
        );
    }
}
