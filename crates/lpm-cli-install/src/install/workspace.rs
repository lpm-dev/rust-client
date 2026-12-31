use super::*;

/// A workspace member dependency that lives at a source directory inside the
/// current workspace and must be linked locally instead of fetched from the
/// registry. Produced by [`extract_workspace_protocol_deps`] and consumed by
/// [`link_workspace_members`].
///
/// (workspace:^ resolver bug):
/// Previously, [`lpm_workspace::resolve_workspace_protocol`] rewrote
/// `"@scope/member": "workspace:^"` into `"@scope/member": "^1.5.0"` and left
/// the entry in `deps`, which then went to the registry resolver and 404'd
/// against npm/upstream because unpublished workspace members can't be fetched
/// remotely. Post-fix, [`extract_workspace_protocol_deps`] strips these
/// entries from `deps` BEFORE the resolver runs and returns them as
/// `WorkspaceMemberLink`s; [`link_workspace_members`] then symlinks them into
/// `node_modules/<name>` directly from the member's source directory after
/// the install pipeline finishes.
#[derive(Debug, Clone)]
pub(super) struct WorkspaceMemberLink {
    /// Package name as declared in the member's package.json (e.g., `@test/core`).
    pub(super) name: String,
    /// Dependency key used for the project-level `node_modules` link.
    pub(super) link_name: String,
    /// Concrete version from the member's own package.json `version` field.
    /// Used only for diagnostics — there is no resolver constraint to satisfy.
    pub(super) version: String,
    /// Absolute path to the workspace package directory containing its
    /// `package.json`. Resolution reads dependency and engine metadata here.
    pub(super) package_dir: PathBuf,
    /// Absolute post-link target. This may be a not-yet-created
    /// `publishConfig.directory` below `package_dir`.
    pub(super) source_dir: PathBuf,
    pub(super) optional: bool,
}

impl WorkspaceMemberLink {
    pub(super) fn resolution_dir(&self) -> &Path {
        if self.source_dir == self.package_dir || self.source_dir.join("package.json").is_file() {
            &self.source_dir
        } else {
            &self.package_dir
        }
    }

    pub(super) fn needs_publish_projection_link(&self) -> bool {
        self.source_dir != self.package_dir && self.resolution_dir() == self.package_dir
    }
}

pub(super) struct WorkspaceInstallContext {
    pub(super) workspace: Option<Arc<lpm_workspace::Workspace>>,
    pub(super) workspace_member_deps: Vec<WorkspaceMemberLink>,
    /// The members the project depends on or peers on that a virtual-store
    /// install installs as copies (see [`MemberCopies`]).
    pub(super) direct_workspace_member_deps: Vec<WorkspaceMemberLink>,
    /// [`MemberCopies::folders`] of this install.
    pub(super) member_copy_folders: Arc<CopiedMemberFolders>,
    pub(super) own_workspace_peers: OwnWorkspacePeers,
    pub(super) all_workspace_members: Arc<WorkspaceMemberIndex>,
    pub(super) catalog_resolutions: Vec<lpm_workspace::CatalogProtocolResolution>,
}

/// Stops the store trusting clone guards for the rest of this process before
/// an install links, when something the process may run could edit linked
/// packages in place: a dependency build without write containment, or the
/// install scripts of any project in the workspace. A later pass of the same
/// command, such as graph-linked members or a filtered install's next target,
/// may run those after this install links.
pub(super) fn distrust_clone_guards_if_links_may_be_edited(
    build_policy_dirs: [&Path; 2],
    workspace: Option<&lpm_workspace::Workspace>,
    no_sandbox: bool,
    global_config: &lpm_cli_config::GlobalConfig,
) {
    if lpm_store::v2::clone_guards_distrusted() {
        return;
    }
    if crate::sandbox_config::dependency_builds_may_run_unsandboxed(
        build_policy_dirs,
        no_sandbox,
        global_config,
    ) || workspace.is_some_and(workspace_projects_may_edit_links)
    {
        lpm_store::v2::distrust_clone_guards();
    }
}

/// Whether a project of `workspace` declares install scripts or turns the
/// sandbox off in its `lpm.toml`. A workspace found clean is remembered for
/// the rest of the process, so a command installing many of its projects
/// scans them once.
fn workspace_projects_may_edit_links(workspace: &lpm_workspace::Workspace) -> bool {
    static CLEAN_WORKSPACE_ROOTS: std::sync::Mutex<Vec<PathBuf>> =
        std::sync::Mutex::new(Vec::new());
    let mut clean_roots = CLEAN_WORKSPACE_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if clean_roots.contains(&workspace.root) {
        return false;
    }
    let projects = || {
        std::iter::once((workspace.root.as_path(), &workspace.root_package)).chain(
            workspace
                .members
                .iter()
                .map(|member| (member.path.as_path(), &member.package)),
        )
    };
    let may_edit = projects().any(|(dir, package)| {
        crate::commands::root_lifecycle::RootProjectLifecycle::from_package(dir, package)
            .has_scripts()
    }) || projects()
        .any(|(dir, _)| crate::sandbox_config::project_sandbox_may_be_off(dir));
    if !may_edit {
        clean_roots.push(workspace.root.clone());
    }
    may_edit
}

pub(super) fn prepare_workspace_install_context(
    project_dir: &Path,
    pkg: &lpm_workspace::PackageJson,
    deps: &mut HashMap<String, String>,
    requested_v2_mode: bool,
    omit_policy: InstallOmitPolicy,
    json_output: bool,
) -> Result<WorkspaceInstallContext, LpmError> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten();
    let members = workspace_member_index(workspace.as_ref())?;
    let WorkspaceMemberLinks {
        member_deps: mut workspace_member_deps,
        own_peers: own_workspace_peers,
        catalog_resolutions,
    } = extract_workspace_member_links(
        project_dir,
        pkg,
        deps,
        workspace.as_deref(),
        &members,
        omit_policy,
        json_output,
    )?;
    let mut own_workspace_peers = own_workspace_peers;
    let copies = match workspace.as_deref() {
        Some(workspace) if requested_v2_mode => take_member_copies(
            project_dir,
            pkg,
            workspace,
            &members,
            &mut workspace_member_deps,
            &mut own_workspace_peers,
        ),
        _ => MemberCopies::default(),
    };
    if omit_policy.dev {
        leave_out_dev_member_links(pkg, &mut workspace_member_deps);
    }
    own_workspace_peers.store_names = copies
        .direct
        .iter()
        .map(|member| member.link_name.clone())
        .collect();

    Ok(WorkspaceInstallContext {
        workspace,
        workspace_member_deps,
        direct_workspace_member_deps: copies.direct,
        member_copy_folders: copies.folders,
        own_workspace_peers,
        all_workspace_members: members,
        catalog_resolutions,
    })
}

/// The workspace members a virtual-store install of a project installs as
/// copies of their files rather than links to their folders, as
/// [`lpm_workspace::WorkspaceInjection`] decides it.
#[derive(Default)]
pub(super) struct MemberCopies {
    /// The members the project depends on, or peers on as a required peer,
    /// that it copies.
    pub(super) direct: Vec<WorkspaceMemberLink>,
    /// The folders of every member the install copies: the direct ones and,
    /// under `injectWorkspacePackages`, the members their copies depend on
    /// or peer on, at any depth. Every other member a package in the
    /// install's graph reaches is linked to its folder.
    pub(super) folders: Arc<CopiedMemberFolders>,
}

/// The folders of the workspace members an install copies (see
/// [`MemberCopies::folders`]).
#[derive(Debug, Default)]
pub struct CopiedMemberFolders {
    /// Each copied member's canonical package folder and, when it has one,
    /// its publish folder: none of them is linked.
    pub all: HashSet<PathBuf>,
    /// The canonical folder each copy is made from (a member's publish
    /// folder when it has one), sorted.
    pub sources: Vec<PathBuf>,
}

impl CopiedMemberFolders {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }
}

/// When a member counts as copied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CopyTiming {
    /// As an install now makes it: a member whose `publishConfig.directory`
    /// isn't built yet stays linked to it, as there is nothing to copy.
    Now,
    /// Once every member's publish directory is built, as its own lifecycle
    /// scripts may do during the install.
    OnceBuilt,
}

/// Whether a project whose injection is `injection` installs `member`, which
/// it depends on or peers on, as a copy, at `timing`.
fn copies_member(
    injection: &lpm_workspace::WorkspaceInjection<'_>,
    member: &WorkspaceMemberLink,
    timing: CopyTiming,
) -> bool {
    (timing == CopyTiming::OnceBuilt || !member.needs_publish_projection_link())
        && injection.injects(&member.link_name)
}

/// Moves the members a virtual-store install of the project at
/// `project_dir`, whose manifest is `pkg`, copies out of its member links
/// `member_deps` and `own_peers` (see [`MemberCopies`]). An optional own
/// peer, and one whose name the project declares for something else, stay
/// links.
pub(super) fn take_member_copies(
    project_dir: &Path,
    pkg: &lpm_workspace::PackageJson,
    workspace: &lpm_workspace::Workspace,
    members: &WorkspaceMemberIndex,
    member_deps: &mut Vec<WorkspaceMemberLink>,
    own_peers: &mut OwnWorkspacePeers,
) -> MemberCopies {
    let injection = lpm_workspace::WorkspaceInjection::new(&workspace.root_package, pkg);
    if injection.is_none() {
        return MemberCopies::default();
    }
    let mut direct = Vec::new();
    member_deps.retain(|member| {
        let copied = copies_member(&injection, member, CopyTiming::Now);
        if copied {
            direct.push(member.clone());
        }
        !copied
    });
    let declared = &own_peers.declared;
    own_peers.links.retain(|peer| {
        let copied = copies_own_peer(&injection, declared, peer, CopyTiming::Now);
        if copied {
            direct.push(peer.clone());
        }
        !copied
    });
    let folders = reached_member_copy_folders(
        project_dir,
        workspace,
        members,
        &injection,
        &direct,
        CopyTiming::Now,
    );
    MemberCopies {
        direct,
        folders: Arc::new(folders),
    }
}

fn copies_own_peer(
    injection: &lpm_workspace::WorkspaceInjection<'_>,
    declared: &DeclaredNames,
    peer: &WorkspaceMemberLink,
    timing: CopyTiming,
) -> bool {
    !peer.optional && copies_member(injection, peer, timing) && !declared.hold_against(peer)
}

/// The canonical package folders of the members the install of the
/// project at `project_dir`, whose manifest is `manifest`, copies, counting
/// the ones it copies once their publish directory is built: what a
/// member's lifecycle scripts produce can end up in such a copy. Read from
/// `workspace` as loaded, without touching the disk for manifests.
pub(super) fn members_meant_to_be_copied(
    project_dir: &Path,
    manifest: &lpm_workspace::PackageJson,
    workspace: &lpm_workspace::Workspace,
    members: &WorkspaceMemberIndex,
) -> HashSet<PathBuf> {
    let injection = lpm_workspace::WorkspaceInjection::new(&workspace.root_package, manifest);
    if injection.is_none() {
        return HashSet::new();
    }
    let mut deps = super::manifest_install_deps(manifest);
    let Ok(WorkspaceMemberLinks {
        member_deps,
        own_peers,
        ..
    }) = extract_workspace_member_links(
        project_dir,
        manifest,
        &mut deps,
        Some(workspace),
        members,
        InstallOmitPolicy::default(),
        true,
    )
    else {
        return HashSet::new();
    };
    let direct: Vec<WorkspaceMemberLink> = member_deps
        .into_iter()
        .filter(|member| copies_member(&injection, member, CopyTiming::OnceBuilt))
        .chain(
            own_peers
                .links
                .iter()
                .filter(|peer| {
                    copies_own_peer(&injection, &own_peers.declared, peer, CopyTiming::OnceBuilt)
                })
                .cloned(),
        )
        .collect();
    reached_member_copy_folders(
        project_dir,
        workspace,
        members,
        &injection,
        &direct,
        CopyTiming::OnceBuilt,
    )
    .all
}

/// [`MemberCopies::folders`] for the copies `direct` of the project at
/// `project_dir`, whose injection is `injection`, counted at `timing`.
fn reached_member_copy_folders(
    project_dir: &Path,
    workspace: &lpm_workspace::Workspace,
    members: &WorkspaceMemberIndex,
    injection: &lpm_workspace::WorkspaceInjection<'_>,
    direct: &[WorkspaceMemberLink],
    timing: CopyTiming,
) -> CopiedMemberFolders {
    let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
    let project = canonicalize(project_dir);
    let mut folders = CopiedMemberFolders {
        all: HashSet::with_capacity(direct.len() * 2),
        sources: Vec::with_capacity(direct.len()),
    };
    let packages: HashMap<PathBuf, &lpm_workspace::PackageJson> = if injection.injects_all() {
        linkable_workspace_packages(workspace)
            .map(|(package, dir)| (canonicalize(dir), package))
            .collect()
    } else {
        HashMap::new()
    };
    let mut queue: Vec<WorkspaceMemberLink> = direct.to_vec();
    while let Some(member) = queue.pop() {
        let package_dir = canonicalize(&member.package_dir);
        if package_dir == project || !folders.all.insert(package_dir.clone()) {
            continue;
        }
        if member.source_dir != member.package_dir {
            folders.all.insert(canonicalize(&member.source_dir));
        }
        folders.sources.push(canonicalize(member.resolution_dir()));
        if !injection.injects_all() {
            continue;
        }
        let Some(&package) = packages.get(&package_dir) else {
            continue;
        };
        // A copy holds what the member's manifest needs at run time: its
        // dependencies and required peers, never its dev dependencies.
        let mut deps = super::manifest_install_deps(package);
        deps.retain(|name, _| {
            package.dependencies.contains_key(name)
                || package.optional_dependencies.contains_key(name)
        });
        let Ok(WorkspaceMemberLinks {
            mut member_deps,
            own_peers,
            ..
        }) = extract_workspace_member_links(
            &member.package_dir,
            package,
            &mut deps,
            Some(workspace),
            members,
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            true,
        )
        else {
            continue;
        };
        leave_out_dev_member_links(package, &mut member_deps);
        let member_injection =
            lpm_workspace::WorkspaceInjection::new(&workspace.root_package, package);
        queue.extend(
            member_deps
                .into_iter()
                .chain(own_peers.links.into_iter().filter(|peer| !peer.optional))
                .filter(|child| copies_member(&member_injection, child, timing)),
        );
    }
    folders.sources.sort_unstable();
    folders.sources.dedup();
    folders
}

/// `MemberCopies::folders` of the install of the project at
/// `project_dir`: what this command's running install of it computed, or,
/// outside one, what its manifest on disk asks for. Empty outside a
/// workspace, under store v1, and for a project that injects nothing.
pub fn member_copy_folders(project_dir: &Path) -> Arc<CopiedMemberFolders> {
    let canonical = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    if let Some((_, registered)) = member_copy_registry()
        .get(&canonical)
        .and_then(|registrations| registrations.last())
    {
        return Arc::clone(registered);
    }
    member_copy_folders_on_disk(project_dir)
}

fn member_copy_folders_on_disk(project_dir: &Path) -> Arc<CopiedMemberFolders> {
    let none = || Arc::clone(&NO_MEMBER_COPIES);
    if !lpm_store::StoreVersion::from_env().uses_virtual_store() {
        return none();
    }
    let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()
    else {
        return none();
    };
    // The manifest as it is now: an install may have rewritten it since the
    // workspace was discovered.
    let Ok(manifest) = lpm_workspace::read_package_json(&project_dir.join("package.json")) else {
        return none();
    };
    if lpm_workspace::WorkspaceInjection::new(&workspace.root_package, &manifest).is_none() {
        return none();
    }
    let Ok(members) = workspace_member_index(Some(&workspace)) else {
        return none();
    };
    let mut deps = super::manifest_install_deps(&manifest);
    let Ok(WorkspaceMemberLinks {
        mut member_deps,
        mut own_peers,
        ..
    }) = extract_workspace_member_links(
        project_dir,
        &manifest,
        &mut deps,
        Some(&workspace),
        &members,
        InstallOmitPolicy::default(),
        true,
    )
    else {
        return none();
    };
    take_member_copies(
        project_dir,
        &manifest,
        &workspace,
        &members,
        &mut member_deps,
        &mut own_peers,
    )
    .folders
}

/// The [`MemberCopies::folders`] of the installs this command is running,
/// by canonical project directory, so every step of an install decides
/// which members it copies the way the install's own manifest did.
fn member_copy_registry() -> std::sync::MutexGuard<'static, MemberCopyRegistry> {
    static REGISTRY: std::sync::LazyLock<std::sync::Mutex<MemberCopyRegistry>> =
        std::sync::LazyLock::new(Default::default);
    REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The live registrations of each project, oldest first, each with its
/// token. The newest one answers; one ends without disturbing the others,
/// whatever order they end in. (Not a task-local: steps of an install read
/// it from blocking threads and tasks it spawns.)
type MemberCopyRegistry = HashMap<PathBuf, Vec<(u64, Arc<CopiedMemberFolders>)>>;

/// Holds an install's [`MemberCopies::folders`] in the registry
/// [`member_copy_folders`] reads while the install runs.
pub(super) struct MemberCopyRegistration {
    project: PathBuf,
    token: u64,
}

impl MemberCopyRegistration {
    pub(super) fn register(project_dir: &Path, folders: &Arc<CopiedMemberFolders>) -> Self {
        static NEXT_TOKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
        let token = NEXT_TOKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        member_copy_registry()
            .entry(project.clone())
            .or_default()
            .push((token, Arc::clone(folders)));
        Self { project, token }
    }
}

impl Drop for MemberCopyRegistration {
    fn drop(&mut self) {
        let mut registry = member_copy_registry();
        if let Some(registrations) = registry.get_mut(&self.project) {
            registrations.retain(|(token, _)| *token != self.token);
            if registrations.is_empty() {
                registry.remove(&self.project);
            }
        }
    }
}

/// The workspace members an install links to their folders, as
/// [`extract_workspace_member_links`] finds them.
pub(super) struct WorkspaceMemberLinks {
    /// The members the project depends on.
    pub(super) member_deps: Vec<WorkspaceMemberLink>,
    /// The members the project peers on.
    pub(super) own_peers: OwnWorkspacePeers,
    /// The `catalog:` dependencies resolved on the way.
    pub(super) catalog_resolutions: Vec<lpm_workspace::CatalogProtocolResolution>,
}

/// The workspace members the install of `project_dir`, with manifest `pkg`
/// and install dependencies `deps`, links to their folders: through
/// `workspace:`, a range a member's version satisfies, a `file:` or `link:`
/// path, an alias, or an own peer. `deps` loses the dependencies a member
/// answers. `members` are [`all_workspace_members`] of `workspace`.
pub(super) fn extract_workspace_member_links(
    project_dir: &Path,
    pkg: &lpm_workspace::PackageJson,
    deps: &mut HashMap<String, String>,
    workspace: Option<&lpm_workspace::Workspace>,
    members: &WorkspaceMemberIndex,
    omit_policy: InstallOmitPolicy,
    json_output: bool,
) -> Result<WorkspaceMemberLinks, LpmError> {
    let (mut workspace_member_deps, catalog_resolutions) = if let Some(ws) = workspace {
        let extracted = extract_indexed_workspace_protocol_deps(deps, members)?;
        if !extracted.is_empty() && !json_output {
            for member in &extracted {
                tracing::debug!(
                    "workspace member (local): {} @ {} from {}",
                    member.name,
                    member.version,
                    member.source_dir.display()
                );
            }
        }

        let catalog_resolutions =
            resolve_install_catalogs(deps, &ws.root_package.catalogs, json_output)?;
        (extracted, catalog_resolutions)
    } else {
        let catalog_resolutions = resolve_install_catalogs(deps, &pkg.catalogs, json_output)?;
        (Vec::new(), catalog_resolutions)
    };

    let semver_workspace_members = extract_matching_workspace_semver_deps(deps, members)?;
    if !semver_workspace_members.is_empty() && !json_output {
        for member in &semver_workspace_members {
            tracing::debug!(
                "workspace member (compatible local version): {} @ {} from {}",
                member.name,
                member.version,
                member.source_dir.display()
            );
        }
    }
    workspace_member_deps.extend(semver_workspace_members);

    pre_extract_file_link_workspace_members(
        deps,
        &mut workspace_member_deps,
        members,
        project_dir,
        json_output,
    );
    // A member the project requires as a peer is required, though the project
    // lists it in `optionalDependencies` too: the install keeps it under
    // every omit policy, and its own optional dependencies stay optional.
    let required_peer_selects = |member: &WorkspaceMemberLink| {
        let Some(workspace) = workspace else {
            return false;
        };
        pkg.peer_dependencies
            .get(&member.link_name)
            .is_some_and(|range| {
                !pkg.peer_dependencies_meta
                    .get(&member.link_name)
                    .is_some_and(|meta| meta.optional)
                    && peer_selects_member(
                        &member.link_name,
                        range,
                        member,
                        &workspace.root_package.catalogs,
                    )
            })
    };
    for member in &mut workspace_member_deps {
        member.optional = pkg.optional_dependencies.contains_key(&member.link_name)
            && !required_peer_selects(member);
    }
    let own_peers = match workspace {
        Some(workspace) => {
            let (links, warnings) = if pkg.peer_dependencies.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                own_workspace_peer_links(project_dir, pkg, workspace, members, omit_policy)
            };
            OwnWorkspacePeers {
                links,
                warnings,
                declared: DeclaredNames::new(project_dir, pkg, &workspace_member_deps),
                store_names: HashSet::new(),
            }
        }
        None => OwnWorkspacePeers::default(),
    };
    Ok(WorkspaceMemberLinks {
        member_deps: workspace_member_deps,
        own_peers,
        catalog_resolutions,
    })
}

/// Leave out of the linked members `member_deps` of the project whose
/// manifest is `pkg` those only a dev dependency declares, for an install
/// that omits dev dependencies, as the packages the resolver finds are. A
/// member the install copies is no linked member: its copy stays in the
/// lockfile, and the omit filters leave it out of what is installed.
pub(super) fn leave_out_dev_member_links(
    pkg: &lpm_workspace::PackageJson,
    member_deps: &mut Vec<WorkspaceMemberLink>,
) {
    member_deps.retain(|member| {
        pkg.dependencies.contains_key(&member.link_name)
            || pkg.optional_dependencies.contains_key(&member.link_name)
    });
}

/// The canonical directories, package and publish, of every workspace
/// member, each of which an install links to its directory unless it
/// copies it (see [`project_linked_member_dirs`]).
pub(super) fn linked_member_dirs(
    all_workspace_members: &[WorkspaceMemberLink],
) -> HashSet<PathBuf> {
    let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
    let mut dirs = HashSet::with_capacity(all_workspace_members.len());
    for member in all_workspace_members {
        dirs.insert(canonicalize(&member.package_dir));
        if member.source_dir != member.package_dir {
            dirs.insert(canonicalize(&member.source_dir));
        }
    }
    dirs
}

/// The projects of the workspace `project_dir` belongs to that an install
/// can link (the members, and the root when it has a name), by their
/// canonical package and publish directories, each to its canonical package
/// directory. Empty outside a workspace.
pub fn workspace_project_folders(project_dir: &Path) -> HashMap<PathBuf, PathBuf> {
    let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()
    else {
        return HashMap::new();
    };
    let Ok(members) = all_workspace_members(Some(&workspace)) else {
        return HashMap::new();
    };
    let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
    let mut folders = HashMap::with_capacity(members.len() * 2);
    for member in &members {
        let package_dir = canonicalize(&member.package_dir);
        if member.source_dir != member.package_dir {
            folders.insert(canonicalize(&member.source_dir), package_dir.clone());
        }
        folders.insert(package_dir.clone(), package_dir);
    }
    folders
}

/// The canonical folders the project at `project_dir`, and every project of
/// its workspace, declare as `link:` dependencies, in any dependency map,
/// directly or through a catalog.
pub fn declared_link_folders(project_dir: &Path) -> HashSet<PathBuf> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten();
    let mut folders = HashSet::new();
    let mut add = |package: &lpm_workspace::PackageJson, dir: &Path| {
        let catalogs = workspace.as_deref().map_or(&package.catalogs, |workspace| {
            &workspace.root_package.catalogs
        });
        for (name, spec) in package
            .dependencies
            .iter()
            .chain(&package.dev_dependencies)
            .chain(&package.optional_dependencies)
            .chain(&package.peer_dependencies)
        {
            let spec = lpm_workspace::resolve_catalog_reference(name, spec, catalogs)
                .ok()
                .flatten()
                .unwrap_or(spec);
            if let Some(path) = spec
                .strip_prefix("link:")
                .or_else(|| lpm_workspace::workspace_relative_path(spec))
            {
                folders.insert(link_folder_path(&dir.join(path)));
            }
        }
    };
    if let Ok(package) = lpm_workspace::read_package_json(&project_dir.join("package.json")) {
        add(&package, project_dir);
    }
    if let Some(workspace) = workspace.as_deref() {
        for (package, dir) in linkable_workspace_packages(workspace) {
            add(package, dir);
        }
    }
    folders
}

/// The canonical directories, package and publish, of the workspace members
/// the install of the project at `project_dir` links to their directories:
/// every member but the ones it copies (see [`member_copy_folders`]). The
/// set of every member is built once per workspace an install scope sees.
pub(super) fn project_linked_member_dirs(project_dir: &Path) -> Arc<HashSet<PathBuf>> {
    let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()
    else {
        return Arc::clone(&NO_LINKED_MEMBER_DIRS);
    };
    let every_member = crate::workspace_discovery_cache::linked_member_dirs(&workspace, || {
        workspace_member_index(Some(&workspace))
            .map(|members| linked_member_dirs(members.members()))
            .unwrap_or_default()
    });
    let copied = member_copy_folders(project_dir);
    if copied.is_empty() {
        return every_member;
    }
    Arc::new(every_member.difference(&copied.all).cloned().collect())
}

static NO_LINKED_MEMBER_DIRS: std::sync::LazyLock<Arc<HashSet<PathBuf>>> =
    std::sync::LazyLock::new(Default::default);

static NO_MEMBER_COPIES: std::sync::LazyLock<Arc<CopiedMemberFolders>> =
    std::sync::LazyLock::new(Default::default);

/// [`project_linked_member_dirs`] for the install of `project_dir` whose
/// graph is `packages`, looked up only when a package there is a local
/// folder that could be one of them.
pub(super) fn linked_member_dirs_for_packages(
    project_dir: &Path,
    packages: &[InstallPackage],
) -> Arc<HashSet<PathBuf>> {
    let has_local_folder = packages
        .iter()
        .any(|package| package.local_folder_source_path().is_some());
    if !has_local_folder {
        return Arc::clone(&NO_LINKED_MEMBER_DIRS);
    }
    project_linked_member_dirs(project_dir)
}

/// Report that `lpm.lock` records the local folders `copies` as copies,
/// which an install that replays it links to their directories instead, or
/// records links from before their folders held a `package.json`.
pub(super) fn report_linked_member_copies(copies: &LinkedFolderCopies, json_output: bool) {
    for message in linked_folder_copy_messages(copies) {
        report_workspace_link_warning(message, json_output);
    }
}

/// The warnings [`report_linked_member_copies`] gives for `copies`.
pub(super) fn linked_folder_copy_messages(copies: &LinkedFolderCopies) -> Vec<String> {
    let mut messages = Vec::new();
    for (names, kind) in [
        (&copies.members, ("workspace member", "workspace members")),
        (
            &copies.links,
            ("`link:` dependency", "`link:` dependencies"),
        ),
    ] {
        if names.is_empty() {
            continue;
        }
        let one = names.len() == 1;
        messages.push(format!(
            "lpm.lock records {} {} as {}, which this install links to {} instead; run `lpm install` and commit lpm.lock",
            if one { kind.0 } else { kind.1 },
            names.join(", "),
            if one { "a copy" } else { "copies" },
            if one { "its directory" } else { "their directories" },
        ));
    }
    for (name, folder) in &copies.links_with_dependencies {
        messages.push(format!(
            "`link:` dependency {name} now runs with its folder's own dependencies: run `lpm install` in {} if its node_modules doesn't hold them",
            lpm_common::sanitize_terminal_inline(&folder.display().to_string()),
        ));
    }
    let unnamed = &copies.links_locked_without_manifest;
    if !unnamed.is_empty() {
        let one = unnamed.len() == 1;
        messages.push(format!(
            "lpm.lock records {} {} from before {} held a package.json; run `lpm install` and commit lpm.lock",
            if one {
                "`link:` dependency"
            } else {
                "`link:` dependencies"
            },
            unnamed.join(", "),
            if one { "its folder" } else { "their folders" },
        ));
    }
    messages
}

/// The versions of the workspace members the project declares and links,
/// under the names it declares them, which no resolution reports: an add
/// writes them to the manifest as it does a resolved version.
pub(super) fn declared_member_versions<'a>(
    members: &'a [WorkspaceMemberLink],
    declared: &'a DeclaredNames,
) -> impl Iterator<Item = (String, lpm_semver::Version)> + 'a {
    members
        .iter()
        .filter(|member| declared.declares_member(member))
        .filter_map(|member| {
            lpm_semver::Version::parse(&member.version)
                .ok()
                .map(|version| (member.link_name.clone(), version))
        })
}

/// The names a project declares as dependencies, each with the workspace
/// member the project links under it, if any.
#[derive(Debug, Default)]
pub(super) struct DeclaredNames(HashMap<String, DeclaredName>);

#[derive(Debug)]
struct DeclaredName {
    member: Option<PathBuf>,
    /// The directory a `file:` or `link:` declaration names, canonical.
    local_dir: Option<PathBuf>,
}

impl DeclaredNames {
    pub(super) fn new(
        project_dir: &Path,
        pkg: &lpm_workspace::PackageJson,
        direct_members: &[WorkspaceMemberLink],
    ) -> Self {
        // The declaration the install uses, as `manifest_install_deps`
        // picks it: `optionalDependencies` over `dependencies` over
        // `devDependencies`.
        let mut effective: HashMap<&str, &str> = HashMap::with_capacity(
            pkg.dependencies.len() + pkg.dev_dependencies.len() + pkg.optional_dependencies.len(),
        );
        for (name, spec) in pkg
            .dev_dependencies
            .iter()
            .chain(&pkg.dependencies)
            .chain(&pkg.optional_dependencies)
        {
            effective.insert(name.as_str(), spec.as_str());
        }
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let mut names: HashMap<String, DeclaredName> = effective
            .into_iter()
            .map(|(name, spec)| {
                let local_dir = lpm_resolver::specifier::local_file_specifier_path(spec)
                    .or_else(|| spec.strip_prefix("link:"))
                    .or_else(|| lpm_workspace::workspace_relative_path(spec))
                    .map(|path| canonicalize(&project_dir.join(path)));
                (
                    name.to_string(),
                    DeclaredName {
                        member: None,
                        local_dir,
                    },
                )
            })
            .collect();
        for member in direct_members {
            if let Some(declared) = names.get_mut(&member.link_name) {
                declared.member = Some(member.package_dir.clone());
            }
        }
        Self(names)
    }

    /// Whether the project declares `link`'s member under `link`'s name.
    pub(super) fn declares_member(&self, link: &WorkspaceMemberLink) -> bool {
        self.0
            .get(&link.link_name)
            .and_then(|declared| declared.member.as_deref())
            .is_some_and(|member| member == link.package_dir)
    }

    /// Whether the project declares `link`'s name for something other than
    /// `link`'s member: the project's own declaration then holds the name.
    pub(super) fn hold_against(&self, link: &WorkspaceMemberLink) -> bool {
        self.0
            .get(&link.link_name)
            .is_some_and(|declared| declared.holds_against(link))
    }
}

impl DeclaredName {
    fn holds_against(&self, link: &WorkspaceMemberLink) -> bool {
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        if let Some(member_dir) = &self.member {
            return member_dir != &link.package_dir
                && canonicalize(member_dir) != canonicalize(&link.package_dir);
        }
        self.local_dir.as_ref().is_none_or(|local_dir| {
            *local_dir != canonicalize(&link.package_dir)
                && *local_dir != canonicalize(&link.source_dir)
        })
    }
}

pub(crate) fn version_satisfies_parsed(
    version: &lpm_resolver::NpmVersion,
    raw_specifier: &str,
) -> bool {
    let Ok(lpm_resolver::Specifier::SemverRange(raw_range)) =
        lpm_resolver::Specifier::parse(raw_specifier)
    else {
        return false;
    };
    let Ok(range) = lpm_resolver::NpmRange::parse(&raw_range) else {
        return false;
    };
    range.satisfies(version)
        || ((range.is_wildcard() || range.is_latest_tag()) && version.is_prerelease())
}

fn version_satisfies(version: &str, raw_specifier: &str) -> bool {
    let Ok(version) = lpm_resolver::NpmVersion::parse(version) else {
        return false;
    };
    version_satisfies_parsed(&version, raw_specifier)
}

/// The project's own workspace peers, which every install of the project
/// links into its own `node_modules`, and the names no member link replaces
/// there.
#[derive(Debug, Default)]
pub(super) struct OwnWorkspacePeers {
    pub(super) links: Vec<WorkspaceMemberLink>,
    /// The names the project declares.
    pub(super) declared: DeclaredNames,
    /// Names a virtual-store install links from the store: the members it
    /// copies (see [`MemberCopies`]).
    pub(super) store_names: HashSet<String>,
    /// Why peers were left out, for the install to report.
    pub(super) warnings: Vec<String>,
}

impl OwnWorkspacePeers {
    /// Whether the project links something other than `member` under its
    /// name: another member as a peer, a package from the store, or what it
    /// declares (see [`link_workspace_members`]).
    pub(super) fn holds_name_against(&self, member: &WorkspaceMemberLink) -> bool {
        self.links.iter().any(|peer| {
            peer.link_name == member.link_name && peer.package_dir != member.package_dir
        }) || self.store_names.contains(&member.link_name)
            || self.declared.hold_against(member)
    }

    pub(super) fn report_warnings(&mut self, json_output: bool) {
        for warning in self.warnings.drain(..) {
            report_workspace_link_warning(warning, json_output);
        }
    }
}

/// The project's own peers that name a workspace member, by `workspace:` or
/// by a range the member's version satisfies, and that no dependency the
/// install keeps under `omit_policy` declares, with why any others that name
/// a workspace member were left out. An `optionalDependencies` entry decides
/// a name also listed under `dependencies`, as it does for the install.
///
/// A required `workspace:` peer, written directly or through a catalog, that
/// names no member or a member whose version it doesn't accept, and a
/// required `catalog:` peer naming a member that the catalogs can't resolve,
/// are left out with a warning; optional ones are left out silently. An
/// optional peer stays when the install omits optional dependencies, so the
/// install records it the same way under every omit policy and leaves it out
/// when it links. A peer under any other range is a registry peer, left to
/// the resolver.
pub(super) fn own_workspace_peer_links(
    project_dir: &Path,
    pkg: &lpm_workspace::PackageJson,
    workspace: &lpm_workspace::Workspace,
    members: &WorkspaceMemberIndex,
    omit_policy: InstallOmitPolicy,
) -> (Vec<WorkspaceMemberLink>, Vec<String>) {
    let kept_dependency = |name: &str| {
        if pkg.optional_dependencies.contains_key(name) {
            !omit_policy.optional
        } else {
            pkg.dependencies.contains_key(name)
                || (!omit_policy.dev && pkg.dev_dependencies.contains_key(name))
        }
    };
    let optional_peer = |name: &str| {
        pkg.peer_dependencies_meta
            .get(name)
            .is_some_and(|meta| meta.optional)
    };
    let mut peers: Vec<(&str, &str)> = pkg
        .peer_dependencies
        .iter()
        .filter(|(name, _)| pkg.name.as_deref() != Some(name.as_str()) && !kept_dependency(name))
        .map(|(name, range)| (name.as_str(), range.as_str()))
        .collect();
    if peers.is_empty() {
        return (Vec::new(), Vec::new());
    }
    peers.sort_unstable();

    let mut links = Vec::with_capacity(peers.len());
    let mut warnings = Vec::new();
    for (name, raw_range) in peers {
        let optional = optional_peer(name);
        let mut leave_out = |reason: &dyn std::fmt::Display| {
            if !optional {
                warnings.push(format!(
                    "not linking peer {name} of {}: {reason}",
                    pkg.name.as_deref().unwrap_or("this project")
                ));
            }
        };
        let member = members.named(name);
        let range = match lpm_workspace::resolve_catalog_reference(
            name,
            raw_range,
            &workspace.root_package.catalogs,
        ) {
            Ok(resolved) => resolved.unwrap_or(raw_range),
            Err(error) => {
                // A catalog miss for a name no member has is a registry
                // peer's, which the workspace links leave alone.
                if member.is_some() {
                    leave_out(&error);
                }
                continue;
            }
        };
        let linked = if range.starts_with("workspace:") {
            if let Some(rel) = lpm_workspace::workspace_relative_path(range) {
                let target_dir = super::package::link_folder_path(&project_dir.join(rel));
                let Some(path_member) = members.at_canonical_dir(
                    &target_dir,
                    crate::workspace_discovery_cache::canonicalize_cached,
                ) else {
                    leave_out(&format_args!("{range} names no workspace member"));
                    continue;
                };
                path_member
            } else {
                let target_name = lpm_workspace::parse_workspace_protocol(name, range)
                    .map_or(name, |(target, _)| target);
                let Some(member) = members.named(target_name) else {
                    leave_out(&format_args!("{range} names no workspace member"));
                    continue;
                };
                if let Err(reason) = lpm_workspace::validate_workspace_protocol_version(
                    target_name,
                    range,
                    &member.version,
                ) {
                    leave_out(&reason);
                    continue;
                }
                member
            }
        } else {
            match member {
                Some(member) if member_satisfies_semver_range(member, range) => member,
                _ => continue,
            }
        };
        links.push(WorkspaceMemberLink {
            link_name: name.to_owned(),
            optional,
            ..linked.clone()
        });
    }
    (links, warnings)
}

/// The [`WorkspaceMemberIndex`] of `workspace`, built once per workspace an
/// install scope sees; empty outside a workspace.
pub(super) fn workspace_member_index(
    workspace: Option<&Arc<lpm_workspace::Workspace>>,
) -> Result<Arc<WorkspaceMemberIndex>, LpmError> {
    let Some(workspace) = workspace else {
        return Ok(Arc::clone(&NO_WORKSPACE_MEMBERS));
    };
    crate::workspace_discovery_cache::memoized(workspace, || {
        all_workspace_members(Some(workspace))
            .map(|members| WorkspaceMemberIndex::from_workspace(workspace, members))
    })
}

static NO_WORKSPACE_MEMBERS: std::sync::LazyLock<Arc<WorkspaceMemberIndex>> =
    std::sync::LazyLock::new(|| Arc::new(WorkspaceMemberIndex::new(Vec::new())));

type BaseWorkspaceCacheEntry = (
    String,
    lpm_resolver::CanonicalKey,
    Arc<lpm_resolver::CachedPackageInfo>,
);

/// The workspace projects an install can link ([`all_workspace_members`]),
/// indexed once for the extraction of many projects' links.
pub(super) struct WorkspaceMemberIndex {
    members: Vec<WorkspaceMemberLink>,
    by_name: HashMap<String, Vec<usize>>,
    by_canonical_dir: std::sync::OnceLock<HashMap<PathBuf, usize>>,
    base_cache_entries: std::sync::OnceLock<Vec<BaseWorkspaceCacheEntry>>,
    workspace_root: Option<PathBuf>,
    skipped_member_symlinks: Vec<lpm_workspace::SkippedMemberSymlink>,
}

impl WorkspaceMemberIndex {
    pub(super) fn from_workspace(
        workspace: &lpm_workspace::Workspace,
        members: Vec<WorkspaceMemberLink>,
    ) -> Self {
        let mut index = Self::new(members);
        index.workspace_root = Some(workspace.root.clone());
        index.skipped_member_symlinks = workspace.skipped_member_symlinks.clone();
        index
    }

    pub(super) fn new(members: Vec<WorkspaceMemberLink>) -> Self {
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::with_capacity(members.len());
        for (index, member) in members.iter().enumerate() {
            by_name.entry(member.name.clone()).or_default().push(index);
        }
        Self {
            members,
            by_name,
            by_canonical_dir: std::sync::OnceLock::new(),
            base_cache_entries: std::sync::OnceLock::new(),
            workspace_root: None,
            skipped_member_symlinks: Vec::new(),
        }
    }

    pub(super) fn seed_resolver_cache(
        &self,
        shared_cache: &lpm_resolver::SharedCache,
        override_set: &lpm_resolver::OverrideSet,
    ) {
        let entries = self.base_cache_entries.get_or_init(|| {
            let mut entries = Vec::with_capacity(self.members.len());
            for (index, member) in self.members.iter().enumerate() {
                if let Some(indices) = self.by_name.get(member.name.as_str()) {
                    let resolved = self.resolve_name_indices(indices);
                    if resolved.len() != 1 || resolved[0] != index {
                        continue;
                    }
                }
                let Some(info) = workspace_member_cache_info(member) else {
                    continue;
                };
                let key = lpm_resolver::CanonicalKey::from_dep_name(&member.name);
                entries.push((member.name.clone(), key, Arc::new(info)));
            }
            entries
        });

        for (name, key, base_info) in entries {
            let entry = if override_set
                .unconditional_workspace_override(name)
                .is_some_and(|version| base_info.workspace_versions.contains(version))
            {
                let mut info = (**base_info).clone();
                info.versions_complete = true;
                info.preserve_workspace_versions = true;
                Arc::new(info)
            } else if override_set.has_workspace_override_for(name) {
                let mut info = (**base_info).clone();
                info.preserve_workspace_versions = true;
                Arc::new(info)
            } else {
                Arc::clone(base_info)
            };
            lpm_resolver::insert_or_merge_cached_package_info(shared_cache, key.clone(), entry);
        }
    }

    pub(super) fn members(&self) -> &[WorkspaceMemberLink] {
        &self.members
    }

    fn resolve_name_indices(&self, indices: &[usize]) -> Vec<usize> {
        if indices.len() <= 1 {
            return indices.to_vec();
        }
        let Some(root) = self.workspace_root.as_deref() else {
            return indices.to_vec();
        };
        let non_root: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&index| {
                !lpm_workspace::is_same_directory(&self.members[index].package_dir, root)
            })
            .collect();
        if non_root.is_empty() {
            indices.to_vec()
        } else {
            non_root
        }
    }

    /// The uniquely named member `name`, or `None` when absent or ambiguous.
    /// When the workspace root shares a name with one workspace member, prefer
    /// the non-root member.
    pub(super) fn named(&self, name: &str) -> Option<&WorkspaceMemberLink> {
        let indices = self.by_name.get(name)?;
        let resolved = self.resolve_name_indices(indices);
        if resolved.len() == 1 {
            Some(&self.members[resolved[0]])
        } else {
            None
        }
    }

    pub(super) fn all_named(&self, name: &str) -> Vec<&WorkspaceMemberLink> {
        let Some(indices) = self.by_name.get(name) else {
            return Vec::new();
        };
        indices.iter().map(|&index| &self.members[index]).collect()
    }

    /// Look up `name`, returning `Err(paths)` when multiple non-root workspace
    /// members share the same name so explicit `workspace:` references fail
    /// loudly. When the workspace root shares a name with one workspace member,
    /// prefer the non-root member.
    pub(super) fn named_checked(
        &self,
        name: &str,
    ) -> Result<Option<&WorkspaceMemberLink>, Vec<&Path>> {
        let Some(indices) = self.by_name.get(name) else {
            return Ok(None);
        };
        let resolved = self.resolve_name_indices(indices);
        if resolved.len() == 1 {
            return Ok(Some(&self.members[resolved[0]]));
        }
        let mut paths: Vec<&Path> = resolved
            .into_iter()
            .map(|index| self.members[index].package_dir.as_path())
            .collect();
        paths.sort_unstable();
        Err(paths)
    }

    /// The member whose package or publish directory is the canonical `dir`.
    fn at_canonical_dir(
        &self,
        dir: &Path,
        canonicalize: impl Fn(&Path) -> std::io::Result<PathBuf>,
    ) -> Option<&WorkspaceMemberLink> {
        let by_dir = self.by_canonical_dir.get_or_init(|| {
            let mut by_dir = HashMap::with_capacity(self.members.len());
            for (index, member) in self.members.iter().enumerate() {
                let canonical = canonicalize(&member.package_dir)
                    .unwrap_or_else(|_| member.package_dir.clone());
                by_dir.entry(canonical).or_insert(index);
                if member.source_dir != member.package_dir {
                    let source_canonical = canonicalize(&member.source_dir)
                        .unwrap_or_else(|_| super::package::link_folder_path(&member.source_dir));
                    by_dir.entry(source_canonical).or_insert(index);
                }
            }
            by_dir
        });
        by_dir.get(dir).map(|&index| &self.members[index])
    }
}

/// Report a warning about workspace links: in the install's JSON report
/// when it prints one, otherwise on the terminal.
fn report_workspace_link_warning(message: String, json_output: bool) {
    if json_output {
        if let Some(unreported) = super::report_capture::push_warning(message) {
            output::warn(&unreported);
        }
    } else {
        output::warn(&message);
    }
}

fn resolve_install_catalogs(
    deps: &mut HashMap<String, String>,
    catalogs: &HashMap<String, HashMap<String, String>>,
    json_output: bool,
) -> Result<Vec<lpm_workspace::CatalogProtocolResolution>, LpmError> {
    if catalogs.is_empty() {
        return Ok(Vec::new());
    }

    let resolved = lpm_workspace::resolve_catalog_protocol(deps, catalogs)
        .map_err(catalog_protocol_error_to_lpm)?;
    if !resolved.is_empty() && !json_output {
        for entry in &resolved {
            tracing::debug!("catalog: {} -> {}", entry.package_name, entry.specifier);
        }
    }
    Ok(resolved)
}

pub(super) fn all_workspace_members(
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<Vec<WorkspaceMemberLink>, LpmError> {
    let Some(workspace) = workspace else {
        return Ok(Vec::new());
    };
    let mut links = Vec::with_capacity(workspace.members.len() + 1);
    for (package, package_dir) in linkable_workspace_packages(workspace) {
        let Some(name) = package.name.as_deref() else {
            continue;
        };
        let version = package.workspace_version();
        validate_workspace_package_identity(name, version)?;
        links.push(WorkspaceMemberLink {
            name: name.to_string(),
            link_name: name.to_string(),
            version: version.to_string(),
            package_dir: package_dir.to_path_buf(),
            source_dir: workspace_package_link_source(package, package_dir)?,
            optional: false,
        });
    }
    Ok(links)
}

fn validate_workspace_package_identity(name: &str, version: &str) -> Result<(), LpmError> {
    lpm_lockfile::Lockfile::validate_package_name_and_version(name, version).map_err(|error| {
        match error {
            lpm_lockfile::LockfileError::InvalidPackageField {
                field: "name",
                reason,
                ..
            } => LpmError::Workspace(format!(
                "workspace package has invalid package name {name:?}: {reason}"
            )),
            lpm_lockfile::LockfileError::InvalidPackageField {
                field: "version",
                reason,
                ..
            } => LpmError::Workspace(format!(
                "workspace package {name:?} has invalid package version {version:?}: {reason}"
            )),
            error => LpmError::Workspace(format!(
                "workspace package {name:?} has invalid identity: {error}"
            )),
        }
    })
}

/// The registry version specs the workspace's packages declare, which the
/// resolver prefers for a peer an install adds (see
/// [`lpm_resolver::RootDependencies::with_workspace_specs`]); built once per
/// workspace an install runs in. `catalog:` specs are resolved; `workspace:`,
/// local, git and aliased specs are left out. `None` outside a workspace.
pub(super) fn workspace_dependency_specs(
    project_dir: &Path,
) -> Option<Arc<lpm_resolver::WorkspaceSpecs>> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir).ok()??;
    Some(crate::workspace_discovery_cache::workspace_specs(
        project_dir,
        || {
            let mut seen = HashSet::new();
            lpm_resolver::WorkspaceSpecs::from_specs(
                linkable_workspace_packages(&workspace)
                    .flat_map(|(package, _)| {
                        package
                            .dependencies
                            .iter()
                            .chain(&package.dev_dependencies)
                            .chain(&package.optional_dependencies)
                    })
                    .filter(|(name, raw)| seen.insert((name.as_str(), raw.as_str())))
                    .filter_map(|(name, raw)| {
                        let spec = lpm_workspace::resolve_catalog_reference(
                            name,
                            raw,
                            &workspace.root_package.catalogs,
                        )
                        .ok()?
                        .unwrap_or(raw);
                        matches!(
                            lpm_resolver::Specifier::parse(spec),
                            Ok(lpm_resolver::Specifier::SemverRange(_))
                        )
                        .then_some((name.as_str(), spec))
                    }),
            )
        },
    ))
}

pub(super) fn linkable_workspace_packages(
    workspace: &lpm_workspace::Workspace,
) -> impl Iterator<Item = (&lpm_workspace::PackageJson, &Path)> {
    std::iter::once((&workspace.root_package, workspace.root.as_path())).chain(
        workspace
            .members
            .iter()
            .map(|member| (&member.package, member.path.as_path())),
    )
}

fn workspace_package_link_source(
    package: &lpm_workspace::PackageJson,
    package_dir: &Path,
) -> Result<PathBuf, LpmError> {
    if package.publish_config.link_directory == Some(false) {
        return Ok(package_dir.to_path_buf());
    }
    let Some(raw_directory) = package.publish_config.directory.as_deref() else {
        return Ok(package_dir.to_path_buf());
    };
    let relative = Path::new(raw_directory);
    if raw_directory.is_empty()
        || relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(LpmError::Workspace(format!(
            "package {} has invalid publishConfig.directory `{raw_directory}`; expected a non-empty path inside the package directory",
            package.name.as_deref().unwrap_or("<unnamed>"),
        )));
    }

    let source_dir = package_dir.join(relative);
    // Resolve containment directly at point of use rather than through the
    // command-scoped canonical-path cache so symlink retargets cannot bypass
    // package-directory bounds.
    let package_root = package_dir.canonicalize().map_err(|error| {
        LpmError::Workspace(format!(
            "failed to resolve workspace package directory {}: {error}",
            package_dir.display()
        ))
    })?;
    let mut existing_ancestor = source_dir.as_path();
    while !existing_ancestor.exists() {
        existing_ancestor = existing_ancestor.parent().ok_or_else(|| {
            LpmError::Workspace(format!(
                "failed to resolve publishConfig.directory {} inside {}",
                source_dir.display(),
                package_dir.display()
            ))
        })?;
    }
    let canonical_ancestor = existing_ancestor.canonicalize().map_err(|error| {
        LpmError::Workspace(format!(
            "failed to resolve publishConfig.directory ancestor {}: {error}",
            existing_ancestor.display()
        ))
    })?;
    if !canonical_ancestor.starts_with(&package_root) {
        return Err(LpmError::Workspace(format!(
            "package {} publishConfig.directory `{raw_directory}` resolves outside its package directory",
            package.name.as_deref().unwrap_or("<unnamed>"),
        )));
    }
    if existing_ancestor == source_dir {
        return Ok(canonical_ancestor);
    }
    let pending_tail = source_dir.strip_prefix(existing_ancestor).map_err(|_| {
        LpmError::Workspace(format!(
            "failed to resolve publishConfig.directory {} inside {}",
            source_dir.display(),
            package_dir.display()
        ))
    })?;
    Ok(canonical_ancestor.join(pending_tail))
}

pub(super) fn build_declared_workspace_identities(
    project_dir: &Path,
) -> HashSet<(PathBuf, String, String)> {
    let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir)
    else {
        return HashSet::new();
    };
    let mut identities = HashSet::with_capacity(workspace.members.len() + 1);
    for (package, path) in linkable_workspace_packages(&workspace) {
        let Some(name) = package.name.as_deref() else {
            continue;
        };
        let version = package.workspace_version();
        if let Ok(canonical) = crate::workspace_discovery_cache::canonicalize_cached(path) {
            identities.insert((canonical, name.to_string(), version.to_string()));
        }
        if package.publish_config.directory.is_some()
            && let Ok(link_source) = workspace_package_link_source(package, path)
            && let Ok(canonical) = link_source.canonicalize()
        {
            identities.insert((canonical, name.to_string(), version.to_string()));
        }
    }
    identities
}

pub(super) fn is_declared_workspace_package_source(
    project_dir: &Path,
    source_dir: &Path,
    package_name: &str,
    package_version: &str,
) -> bool {
    let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir)
    else {
        return false;
    };

    linkable_workspace_packages(&workspace).any(|(package, path)| {
        package.name.as_deref() == Some(package_name)
            && package.workspace_version() == package_version
            && (crate::workspace_discovery_cache::canonicalize_cached(path)
                .is_ok_and(|path| path == source_dir)
                || (package.publish_config.directory.is_some()
                    && workspace_package_link_source(package, path)
                        .and_then(|path| {
                            path.canonicalize().map_err(|error| {
                                LpmError::Workspace(format!(
                                    "failed to resolve workspace package source {}: {error}",
                                    path.display()
                                ))
                            })
                        })
                        .is_ok_and(|path| path == source_dir)))
    })
}

/// What a command about to change several workspace members does to them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberMutation {
    Add,
    Remove,
}

impl MemberMutation {
    const fn command(self) -> &'static str {
        match self {
            Self::Add => "lpm install",
            Self::Remove => "lpm uninstall",
        }
    }

    const fn verb(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }

    const fn progressive(self) -> &'static str {
        match self {
            Self::Add => "Adding",
            Self::Remove => "Removing",
        }
    }
}

/// Interactive confirmation for multi-member workspace mutations.
///
/// Prints the target set (always, in human mode) and asks "Proceed? [y/N]"
/// only when every precondition for a genuinely-interactive run is met:
/// `yes` flag is false, `json_output` is false, and stdin is a real TTY.
/// Any one of those being true bypasses the prompt without error — the
/// preview still prints so terminal users and log readers see what's about
/// to happen.
///
/// Returns `Err(LpmError::ConfirmationDeclined)` when the user declines and
/// `Err(LpmError::ConfirmationRequired)` when stdin ends or fails before an
/// answer, so callers propagate via `?` and no manifest is touched.
pub fn confirm_multi_member_mutation(
    mutation: MemberMutation,
    package_count: usize,
    manifests: &[PathBuf],
    yes: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    use std::io::{BufRead, IsTerminal, Write};

    // Preview line: print in human mode regardless of prompt path so users
    // still see the target set even when `--yes` or CI skips the prompt.
    if !json_output {
        output::info(&format!(
            "{} {} package(s) across {} workspace member(s):",
            mutation.progressive(),
            package_count,
            manifests.len(),
        ));
        for path in manifests {
            let label = path.parent().and_then(|p| p.file_name()).map_or_else(
                || path.display().to_string(),
                |n| n.to_string_lossy().to_string(),
            );
            println!(
                "  {}",
                lpm_common::sanitize_terminal_inline(&label).dimmed()
            );
        }
    }

    // Three bypass paths, in order of decreasing "caller intent": explicit
    // `--yes`, JSON mode, and non-interactive stdin. Any of them skip the
    // prompt entirely. The preview above already ran, so the user still has
    // a paper trail of what we mutated.
    if yes || json_output || !std::io::stdin().is_terminal() {
        return Ok(());
    }

    // Interactive prompt. Default is No — a blank enter aborts, matching
    // every destructive prompt in the codebase.
    let prompt = format!(
        "Proceed with {} {} package(s) across {} members? [y/N] ",
        mutation.progressive().to_lowercase(),
        package_count,
        manifests.len(),
    );
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();

    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => {
            return Err(LpmError::ConfirmationRequired {
                command: mutation.command(),
                change: format!(
                    "{} {package_count} package(s) across {} workspace members",
                    mutation.verb(),
                    manifests.len(),
                ),
                help: "No input was received on stdin. Check the members listed above, then run it again with `--yes`.",
                agent_command: None,
            });
        }
        Ok(_) => {}
    }
    let answer = line.trim().to_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(())
    } else {
        Err(LpmError::ConfirmationDeclined(format!(
            "aborted by user; no package.json was modified. Pass `--yes` / `-y` to \
             skip this prompt in scripts (got: {:?})",
            line.trim()
        )))
    }
}

/// Strip `workspace:*` / `workspace:^` / `workspace:~` / `workspace:<exact>`
/// dependencies from `deps` and return them as a list of locally-resolvable
/// links. The resolver never sees these entries — they bypass the registry
/// entirely and are linked from disk by [`link_workspace_members`].
///
/// this replaces the previous
/// "[`lpm_workspace::resolve_workspace_protocol`] rewrites in place, then the
/// resolver fetches from the registry" pattern, which 404'd whenever a
/// workspace member was unpublished (the common case in monorepos that
/// internally develop libraries before any release).
///
/// Returns `Err(LpmError::Workspace)` if a `workspace:` reference points at a
/// package name that is not the named workspace root or a discovered member.
/// This preserves the validation behavior of `resolve_workspace_protocol` so
/// that typos in local deps still hard-error instead of silently shipping no
/// dependency.
///
/// Members are matched by their declared `package.json` `name` field, not by
/// directory name. The version field is read from the member's own
/// `package.json` (defaulting to `0.0.0` if absent, mirroring how
/// `resolve_workspace_protocol` handled the same case).
pub(super) fn extract_workspace_protocol_deps(
    deps: &mut HashMap<String, String>,
    workspace: &lpm_workspace::Workspace,
) -> Result<Vec<WorkspaceMemberLink>, LpmError> {
    // First pass: identify the names of workspace: entries. We can't mutate
    // `deps` while iterating it, so we collect the names + their original
    // protocol strings, then validate + remove in a second pass.
    let mut workspace_names: Vec<(String, String)> = deps
        .iter()
        .filter(|(_, range)| {
            range.starts_with("workspace:")
                && lpm_workspace::workspace_relative_path(range).is_none()
        })
        .map(|(name, range)| (name.clone(), range.clone()))
        .collect();

    // Deterministic order so the returned list (and any error message) is
    // stable for tests + JSON output. HashMap iteration order is randomized.
    workspace_names.sort_by(|a, b| a.0.cmp(&b.0));

    if workspace_names.is_empty() {
        return Ok(Vec::new());
    }

    let mut extracted = Vec::with_capacity(workspace_names.len());
    for (name, range) in &workspace_names {
        let target_name = lpm_workspace::parse_workspace_protocol(name, range)
            .map_or(name.as_str(), |(target, _)| target);
        let mut matches: Vec<_> = linkable_workspace_packages(workspace)
            .filter(|(package, _)| package.name.as_deref() == Some(target_name))
            .collect();
        if matches.len() > 1 {
            let non_root: Vec<_> = matches
                .iter()
                .copied()
                .filter(|(_, dir)| !lpm_workspace::is_same_directory(dir, &workspace.root))
                .collect();
            if !non_root.is_empty() {
                matches = non_root;
            }
        }
        if matches.len() > 1 {
            let mut paths: Vec<String> = matches
                .iter()
                .map(|(_, dir)| dir.display().to_string())
                .collect();
            paths.sort_unstable();
            return Err(LpmError::Workspace(format!(
                "{range} references ambiguous package '{target_name}' declared by multiple workspace members: {}",
                paths.join(", ")
            )));
        }
        let (package, package_dir) = matches.into_iter().next().ok_or_else(|| {
            not_a_workspace_member(
                range,
                target_name,
                linkable_workspace_packages(workspace)
                    .filter_map(|(package, _)| package.name.as_deref()),
                Some(workspace.root.as_path()),
                &workspace.skipped_member_symlinks,
            )
        })?;

        let version = package.workspace_version().to_string();
        validate_workspace_package_identity(target_name, &version)?;
        lpm_workspace::validate_workspace_protocol_version(target_name, range, &version)
            .map_err(LpmError::Workspace)?;
        let source_dir = workspace_package_link_source(package, package_dir)?;

        extracted.push(WorkspaceMemberLink {
            name: target_name.to_string(),
            link_name: name.clone(),
            version,
            package_dir: package_dir.to_path_buf(),
            source_dir,
            optional: false,
        });
    }

    // Validation passed for every entry — now remove them from `deps`.
    for (name, _) in &workspace_names {
        deps.remove(name);
    }

    Ok(extracted)
}

/// [`extract_workspace_protocol_deps`] against `members`, the workspace's
/// [`all_workspace_members`], which have passed its checks already.
pub(super) fn extract_indexed_workspace_protocol_deps(
    deps: &mut HashMap<String, String>,
    members: &WorkspaceMemberIndex,
) -> Result<Vec<WorkspaceMemberLink>, LpmError> {
    let mut workspace_names: Vec<(&String, &String)> = deps
        .iter()
        .filter(|(_, range)| {
            range.starts_with("workspace:")
                && lpm_workspace::workspace_relative_path(range).is_none()
        })
        .collect();
    if workspace_names.is_empty() {
        return Ok(Vec::new());
    }
    workspace_names.sort_unstable();
    let mut extracted = Vec::with_capacity(workspace_names.len());
    for (name, range) in workspace_names {
        let target_name = lpm_workspace::parse_workspace_protocol(name, range)
            .map_or(name.as_str(), |(target, _)| target);
        let member = match members.named_checked(target_name) {
            Ok(Some(member)) => member,
            Ok(None) => {
                return Err(not_a_workspace_member(
                    range,
                    target_name,
                    members.members().iter().map(|member| member.name.as_str()),
                    members.workspace_root.as_deref(),
                    &members.skipped_member_symlinks,
                ));
            }
            Err(paths) => {
                let path_list = paths
                    .into_iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(LpmError::Workspace(format!(
                    "{range} references ambiguous package '{target_name}' declared by multiple workspace members: {path_list}"
                )));
            }
        };
        lpm_workspace::validate_workspace_protocol_version(target_name, range, &member.version)
            .map_err(LpmError::Workspace)?;
        extracted.push(WorkspaceMemberLink {
            link_name: name.clone(),
            optional: false,
            ..member.clone()
        });
    }
    for member in &extracted {
        deps.remove(&member.link_name);
    }
    Ok(extracted)
}

pub(super) fn emit_skipped_member_symlink_warnings(
    skipped: &[lpm_workspace::SkippedMemberSymlink],
    json_output: bool,
) {
    for entry in skipped {
        let message = format!(
            "Skipped symlinked workspace member '{}' (target: '{}'); workspace members must be real directories inside the workspace root. Move the package to a real path or use a `link:` dependency.",
            entry.path, entry.target
        );
        super::report_capture::push_structured_warning(serde_json::json!({
            "code": "workspace_member_symlink_skipped",
            "path": entry.path,
            "target": entry.target,
            "message": message,
        }));
        if !json_output {
            crate::install_ui::warn_untrusted(&message);
        }
    }
}

fn find_skipped_symlink_providing_package<'a>(
    workspace_root: Option<&Path>,
    skipped_symlinks: &'a [lpm_workspace::SkippedMemberSymlink],
    target_name: &str,
) -> Option<&'a lpm_workspace::SkippedMemberSymlink> {
    let ws_root = workspace_root?;
    for entry in skipped_symlinks {
        let target_path = Path::new(&entry.target);
        let resolved_dir = if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            let link_path = ws_root.join(&entry.path);
            link_path.parent().unwrap_or(ws_root).join(target_path)
        };
        let manifest_path = resolved_dir.join("package.json");
        let Ok((content, _)) = lpm_common::read_text_regular_file_capped_with_metadata(
            &manifest_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) else {
            continue;
        };
        let Ok(value) =
            serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content))
        else {
            continue;
        };
        if value.get("name").and_then(serde_json::Value::as_str) == Some(target_name) {
            return Some(entry);
        }
    }
    None
}

fn not_a_workspace_member<'a>(
    range: &str,
    name: &str,
    available: impl Iterator<Item = &'a str>,
    workspace_root: Option<&Path>,
    skipped_symlinks: &[lpm_workspace::SkippedMemberSymlink],
) -> LpmError {
    let mut available: Vec<&str> = available.collect();
    available.sort_unstable();
    let available = if available.is_empty() {
        "(none)".to_string()
    } else {
        available.join(", ")
    };
    if let Some(skipped) =
        find_skipped_symlink_providing_package(workspace_root, skipped_symlinks, name)
    {
        return LpmError::Workspace(format!(
            "{range} references package '{name}', which is located at symlinked workspace member '{}' (target: '{}') and was skipped because workspace members cannot be symlinks. Use the real directory path or a `link:` dependency instead. Available members: {available}",
            skipped.path, skipped.target
        ));
    }
    LpmError::Workspace(format!(
        "{range} references package '{name}' which is not a workspace member. \
         Available members: {available}"
    ))
}

pub(super) fn extract_matching_workspace_semver_deps(
    deps: &mut HashMap<String, String>,
    members: &WorkspaceMemberIndex,
) -> Result<Vec<WorkspaceMemberLink>, LpmError> {
    if deps.is_empty() || members.members().is_empty() {
        return Ok(Vec::new());
    }
    let mut matching: Vec<&WorkspaceMemberLink> = Vec::new();
    for (name, raw_specifier) in deps.iter() {
        match members.named_checked(name) {
            Ok(Some(member)) if member_satisfies_semver_range(member, raw_specifier) => {
                matching.push(member);
            }
            Ok(_) => {}
            Err(paths) => {
                if members
                    .all_named(name)
                    .into_iter()
                    .any(|member| member_satisfies_semver_range(member, raw_specifier))
                {
                    let path_list = paths
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(LpmError::Workspace(format!(
                        "{raw_specifier} references ambiguous package '{name}' declared by multiple workspace members: {path_list}"
                    )));
                }
            }
        }
    }
    matching.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    let mut extracted = Vec::with_capacity(matching.len());
    for member in matching {
        deps.remove(&member.name);
        extracted.push(member.clone());
    }
    Ok(extracted)
}

/// Whether the peer on `name` with range `raw_range` selects `member`, as
/// [`own_workspace_peer_links`] matches a peer to a member: by `workspace:`,
/// directly or through a catalog, or by a range the member's version
/// satisfies.
fn peer_selects_member(
    name: &str,
    raw_range: &str,
    member: &WorkspaceMemberLink,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> bool {
    let Ok(resolved) = lpm_workspace::resolve_catalog_reference(name, raw_range, catalogs) else {
        return false;
    };
    let range = resolved.unwrap_or(raw_range);
    if range.starts_with("workspace:") {
        if lpm_workspace::workspace_relative_path(range).is_some() {
            return member.name == name;
        }
        let target_name =
            lpm_workspace::parse_workspace_protocol(name, range).map_or(name, |(target, _)| target);
        member.name == target_name
            && lpm_workspace::validate_workspace_protocol_version(
                target_name,
                range,
                &member.version,
            )
            .is_ok()
    } else {
        member.name == name && member_satisfies_semver_range(member, range)
    }
}

/// Whether `raw_specifier` is a semver range `member`'s version satisfies.
fn member_satisfies_semver_range(member: &WorkspaceMemberLink, raw_specifier: &str) -> bool {
    version_satisfies(&member.version, raw_specifier)
}

/// What the resolver knows of a workspace member: its version alone. An
/// install links a member to its folder, where the member's own install
/// resolves its dependencies and peers, so a graph that reaches a member ends
/// there; the member's engines are checked when it is linked.
fn workspace_member_cache_info(
    member: &WorkspaceMemberLink,
) -> Option<lpm_resolver::CachedPackageInfo> {
    let version = lpm_resolver::NpmVersion::parse(&member.version).ok()?;
    let manifest = lpm_resolver::ManifestVersion {
        version: version.clone(),
        dependencies: Vec::new(),
        peer_dependencies: Vec::new(),
        node_engine: None,
        platform: None,
        dist: lpm_resolver::CachedDistInfo {
            published_at: Some("1970-01-01T00:00:00.000Z".to_string()),
            published_at_unix: Some(0),
            ..lpm_resolver::CachedDistInfo::default()
        },
    };
    Some(lpm_resolver::CachedPackageInfo::from_manifest_versions(
        Some("1970-01-01T00:00:00.000Z".to_string()),
        true,
        false,
        HashSet::new(),
        HashSet::from([version]),
        true,
        None,
        vec![manifest],
    ))
}

fn local_override_manifest_version(
    target: &LocalOverrideTarget,
) -> Option<(lpm_resolver::NpmVersion, lpm_resolver::ManifestVersion)> {
    let version = lpm_resolver::NpmVersion::parse(&target.version).ok()?;
    let dependencies = target
        .dependencies
        .iter()
        .map(|(name, range, optional)| {
            let (effective_range, alias) = match lpm_resolver::ranges::parse_npm_alias(range) {
                Some(parsed) => (parsed.range, Some(parsed.target)),
                None => (range.clone(), None),
            };
            lpm_resolver::ManifestDependency {
                name: name.clone(),
                range: effective_range,
                alias,
                optional: *optional,
                bundled: false,
            }
        })
        .collect();
    let peer_dependencies = target
        .peer_dependencies
        .iter()
        .map(|(name, range, optional)| {
            let (effective_range, alias) = match lpm_resolver::ranges::parse_npm_alias(range) {
                Some(parsed) => (parsed.range, Some(parsed.target)),
                None => (range.clone(), None),
            };
            lpm_resolver::ManifestPeerDependency {
                name: name.clone(),
                range: effective_range,
                alias,
                optional: *optional,
            }
        })
        .collect();
    let manifest = lpm_resolver::ManifestVersion {
        version: version.clone(),
        dependencies,
        peer_dependencies,
        node_engine: None,
        platform: None,
        dist: lpm_resolver::CachedDistInfo {
            published_at: Some("1970-01-01T00:00:00.000Z".to_string()),
            published_at_unix: Some(0),
            ..lpm_resolver::CachedDistInfo::default()
        },
    };
    Some((version, manifest))
}

pub(super) fn seed_local_override_targets_into_cache(
    shared_cache: &lpm_resolver::SharedCache,
    targets: &[LocalOverrideTarget],
    override_set: &lpm_resolver::OverrideSet,
) {
    let mut grouped: HashMap<&str, Vec<&LocalOverrideTarget>> = HashMap::new();
    for target in targets {
        grouped
            .entry(target.name.as_str())
            .or_default()
            .push(target);
    }
    for (name, group) in grouped {
        let mut versions = HashSet::new();
        let mut manifests = Vec::new();
        for target in group {
            if let Some((ver, manifest)) = local_override_manifest_version(target)
                && versions.insert(ver)
            {
                manifests.push(manifest);
            }
        }
        if manifests.is_empty() {
            continue;
        }
        let local_info = lpm_resolver::CachedPackageInfo::from_manifest_versions(
            Some("1970-01-01T00:00:00.000Z".to_string()),
            true,
            false,
            HashSet::new(),
            versions,
            true,
            None,
            manifests,
        );
        let unconditional = override_set
            .unconditional_local_override(name)
            .is_some_and(|version| local_info.workspace_versions.contains(version));
        let mut wrapper = lpm_resolver::CachedPackageInfo::empty();
        wrapper.versions_complete = unconditional;
        wrapper.trust_metadata_complete = unconditional;
        wrapper.release_metadata_complete = unconditional;
        wrapper.platform_metadata_complete = unconditional;
        wrapper.local_override_manifests = Some(Arc::new(local_info));
        let key = lpm_resolver::CanonicalKey::from_dep_name(name);
        lpm_resolver::insert_or_merge_cached_package_info(shared_cache, key, Arc::new(wrapper));
    }
}

pub(super) fn seed_workspace_resolver_cache(
    shared_cache: &lpm_resolver::SharedCache,
    members: &[WorkspaceMemberLink],
    override_set: &lpm_resolver::OverrideSet,
) {
    let mut name_counts: HashMap<&str, usize> = HashMap::with_capacity(members.len());
    for member in members {
        *name_counts.entry(member.name.as_str()).or_insert(0) += 1;
    }
    for member in members {
        if name_counts.get(member.name.as_str()).copied().unwrap_or(0) > 1 {
            continue;
        }
        let Some(mut info) = workspace_member_cache_info(member) else {
            continue;
        };
        if override_set
            .unconditional_workspace_override(&member.name)
            .is_some_and(|version| info.workspace_versions.contains(version))
        {
            info.versions_complete = true;
            info.preserve_workspace_versions = true;
        } else if override_set.has_workspace_override_for(&member.name) {
            info.preserve_workspace_versions = true;
        }
        let key = lpm_resolver::CanonicalKey::from_dep_name(&member.name);
        lpm_resolver::insert_or_merge_cached_package_info(shared_cache, key, Arc::new(info));
    }
}

pub(super) fn validate_workspace_self_dependencies(
    pkg: &lpm_workspace::PackageJson,
    install_deps: &mut HashMap<String, String>,
) -> Result<(), LpmError> {
    let Some(package_name) = pkg.name.as_deref() else {
        return Ok(());
    };

    let is_self_workspace_spec = |dep_key: &str, spec: &str| {
        if !spec.starts_with("workspace:") {
            return false;
        }
        match lpm_workspace::workspace_relative_path(spec) {
            None => lpm_workspace::parse_workspace_protocol(dep_key, spec)
                .is_some_and(|(target, _)| target == package_name),
            Some(rel) => Path::new(rel)
                .components()
                .all(|c| matches!(c, std::path::Component::CurDir)),
        }
    };

    for (section, deps) in [
        ("dependencies", &pkg.dependencies),
        ("peerDependencies", &pkg.peer_dependencies),
        ("optionalDependencies", &pkg.optional_dependencies),
    ] {
        for (dep_key, spec) in deps {
            if is_self_workspace_spec(dep_key, spec) {
                return Err(LpmError::Workspace(format!(
                    "workspace member `{package_name}` depends on itself via {section}.{dep_key} = `{spec}`"
                )));
            }
        }
    }

    let dev_self_keys: Vec<String> = pkg
        .dev_dependencies
        .iter()
        .filter(|(dep_key, spec)| {
            !pkg.dependencies.contains_key(*dep_key) && is_self_workspace_spec(dep_key, spec)
        })
        .map(|(dep_key, _)| dep_key.clone())
        .collect();
    for dep_key in dev_self_keys {
        install_deps.remove(&dep_key);
    }

    Ok(())
}

fn relative_local_source_path(project_dir: &Path, source_dir: &Path) -> String {
    let source_path = match (
        crate::workspace_discovery_cache::canonicalize_cached(project_dir),
        crate::workspace_discovery_cache::canonicalize_cached(source_dir),
    ) {
        (Ok(base), Ok(target)) => pathdiff::diff_paths(&target, &base),
        _ => pathdiff::diff_paths(source_dir, project_dir),
    }
    .unwrap_or_else(|| source_dir.to_path_buf());
    let mut source = source_path.to_string_lossy().replace('\\', "/");
    if source.is_empty() {
        source.push('.');
    }
    source
}

pub(super) fn workspace_member_source(project_dir: &Path, source_dir: &Path) -> String {
    format!(
        "directory+{}",
        relative_local_source_path(project_dir, source_dir)
    )
}

pub(super) fn local_link_source(project_dir: &Path, source_dir: &Path) -> String {
    format!(
        "link+{}",
        relative_local_source_path(project_dir, source_dir)
    )
}

pub(super) fn rewrite_workspace_resolved_sources(
    resolved: &[lpm_resolver::ResolvedPackage],
    packages: &mut [InstallPackage],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    workspace_members: &[WorkspaceMemberLink],
    local_override_targets: &[LocalOverrideTarget],
    local_override_nodes: &HashSet<lpm_common::ResolutionNodeId>,
    project_dir: &Path,
) -> Result<(), LpmError> {
    if workspace_members.is_empty() && local_override_targets.is_empty() {
        return Ok(());
    }
    let mut members_by_name: HashMap<&str, Option<&WorkspaceMemberLink>> =
        HashMap::with_capacity(workspace_members.len());
    for member in workspace_members {
        members_by_name
            .entry(member.name.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(member));
    }

    for (resolved_pkg, package) in resolved.iter().zip(packages.iter_mut()) {
        let Ok(version) = lpm_resolver::NpmVersion::parse(&package.version) else {
            continue;
        };
        if local_override_nodes.contains(&resolved_pkg.resolution_id)
            && let Some(target) = local_override_targets.iter().find(|target| {
                target.name == package.name
                    && lpm_resolver::NpmVersion::parse(&target.version)
                        .ok()
                        .map_or(package.version == target.version, |tv| tv == version)
            })
        {
            package.source = if target.is_link {
                local_link_source(project_dir, &target.dir)
            } else {
                workspace_member_source(project_dir, &target.dir)
            };
            package.is_lpm = false;
            package.integrity = None;
            package.registry_signatures.clear();
            package.registry_published_at = None;
            package.tarball_url = None;
            package.metadata_checked_for_tarball = false;
            if target.is_link {
                if let Some(linked) = read_linked_manifest_semantics(&target.dir, &package.name)? {
                    package.platform = linked.platform;
                    package.node_engine = linked.node_engine;
                    package.manifest_fingerprint = Some(linked.fingerprint);
                } else {
                    package.platform = None;
                    package.node_engine = None;
                    package.manifest_fingerprint = None;
                }
            } else {
                let semantics = read_local_manifest_semantics(&target.dir)?;
                package.platform = semantics.platform;
                package.node_engine = semantics.node_engine;
                package.manifest_fingerprint = Some(semantics.fingerprint);
            }
            continue;
        }
        let canonical = CanonicalKey::from_dep_name(&package.name);
        let selected_from_workspace = resolver_cache
            .get(&canonical)
            .is_some_and(|info| info.workspace_versions.contains(&version));
        if !selected_from_workspace {
            continue;
        }
        let Some(Some(member)) = members_by_name.get(package.name.as_str()) else {
            continue;
        };
        let member_version = lpm_resolver::NpmVersion::parse(&member.version).ok();
        if member_version
            .as_ref()
            .map_or(package.version != member.version, |mv| *mv != version)
        {
            continue;
        }
        package.source = workspace_member_source(project_dir, member.resolution_dir());
        package.is_lpm = false;
        package.integrity = None;
        package.registry_signatures.clear();
        package.registry_published_at = None;
        package.tarball_url = None;
        package.metadata_checked_for_tarball = false;
        let semantics = read_local_manifest_semantics(member.resolution_dir())?;
        package.platform = semantics.platform;
        package.node_engine = semantics.node_engine;
        package.manifest_fingerprint = Some(semantics.fingerprint);
    }
    Ok(())
}

/// Add to `workspace_member_deps` the workspace members the graph
/// `packages` links at the project's root. Under the virtual store
/// (`virtual_store`), a member only a package reaches is linked from that
/// package's own entry, not at the root; store v1's copied folders find
/// every member their graph holds through the project's root.
pub(super) fn append_workspace_links_from_local_packages(
    project_dir: &Path,
    packages: &[InstallPackage],
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    all_workspace_members: &[WorkspaceMemberLink],
    skip_workspace_members: &[WorkspaceMemberLink],
    virtual_store: bool,
) {
    let rooted_local_folder = |package: &InstallPackage| {
        package.local_folder_source_path().is_some()
            && (!virtual_store
                || package
                    .root_link_names
                    .as_ref()
                    .is_some_and(|names| !names.is_empty()))
    };
    if all_workspace_members.is_empty() || !packages.iter().any(rooted_local_folder) {
        return;
    }
    let canonicalize_path = crate::workspace_discovery_cache::canonicalize_or_original;
    let skipped: HashSet<(String, PathBuf)> = skip_workspace_members
        .iter()
        .map(|m| (m.link_name.clone(), canonicalize_path(&m.source_dir)))
        .collect();
    let mut seen: HashSet<(String, PathBuf)> = workspace_member_deps
        .iter()
        .map(|member| {
            (
                member.link_name.clone(),
                canonicalize_path(&member.source_dir),
            )
        })
        .collect();
    let mut members_by_identity: HashMap<(&str, &str), Vec<&WorkspaceMemberLink>> =
        HashMap::with_capacity(all_workspace_members.len());
    for member in all_workspace_members {
        members_by_identity
            .entry((member.name.as_str(), member.version.as_str()))
            .or_default()
            .push(member);
    }
    // A member only copied members' own graphs reach (through their
    // dependencies, `file:` folders or aliases, at any depth) belongs to
    // those copies: the project gets no link to it.
    let copies = member_copy_folders(project_dir);
    let reached_outside_copies = (!copies.is_empty())
        .then(|| packages_reached_outside_copies(project_dir, packages, &copies.all));

    for (index, package) in packages
        .iter()
        .enumerate()
        .filter(|(_, package)| rooted_local_folder(package))
    {
        let Some(candidates) =
            members_by_identity.get(&(package.name.as_str(), package.version.as_str()))
        else {
            continue;
        };
        if !package.is_direct
            && reached_outside_copies
                .as_ref()
                .is_some_and(|reached| !reached.contains(&index))
        {
            continue;
        }
        let Ok(source) = package.source_kind() else {
            continue;
        };
        let local_path = match source {
            lpm_lockfile::Source::Directory { path } | lpm_lockfile::Source::Link { path } => {
                project_dir.join(path)
            }
            _ => continue,
        };
        let canonical_source = canonicalize_path(&local_path);
        let Some(member) = candidates.iter().copied().find(|member| {
            canonicalize_path(&member.package_dir) == canonical_source
                || canonicalize_path(&member.source_dir) == canonical_source
        }) else {
            continue;
        };
        if skipped.contains(&(member.link_name.clone(), canonical_source.clone())) {
            continue;
        }
        if seen.insert((member.link_name.clone(), canonical_source)) {
            workspace_member_deps.push(member.clone());
        }
    }
}

/// The indices of the `packages` the install of `project_dir` reaches from
/// its direct dependencies along dependency and peer edges without passing
/// through a member it copies (one whose folder is in `copied`).
fn packages_reached_outside_copies(
    project_dir: &Path,
    packages: &[InstallPackage],
    copied: &HashSet<PathBuf>,
) -> HashSet<usize> {
    let mut by_instance = HashMap::with_capacity(packages.len());
    let mut by_identity: HashMap<(&str, String), usize> = HashMap::with_capacity(packages.len());
    for (index, package) in packages.iter().enumerate() {
        if let Some(instance_id) = package.instance_id {
            by_instance.insert(instance_id, index);
        }
        by_identity.insert((package.name.as_str(), package.version.clone()), index);
        // An edge to a local package names it by its source's wrapper id.
        if let Some(wrapper_id) = package.wrapper_id_for_source() {
            by_identity.insert((package.name.as_str(), wrapper_id), index);
        }
    }
    let is_copy: Vec<bool> = packages
        .iter()
        .map(|package| package.linked_member_dir(project_dir, copied).is_some())
        .collect();
    let target = |exact: Option<&lpm_common::PackageInstanceId>, name: &str, version: &str| {
        exact
            .and_then(|instance_id| by_instance.get(instance_id).copied())
            .or_else(|| by_identity.get(&(name, version.to_string())).copied())
    };

    let mut reached = HashSet::with_capacity(packages.len());
    let mut queue: Vec<usize> = (0..packages.len())
        .filter(|&index| packages[index].is_direct && !is_copy[index])
        .collect();
    while let Some(index) = queue.pop() {
        if !reached.insert(index) {
            continue;
        }
        let package = &packages[index];
        let dependencies = package.dependencies.iter().map(|(local, version)| {
            let name = package.aliases.get(local).unwrap_or(local);
            target(package.dependency_targets.get(local), name, version)
        });
        let peers = package.peers.iter().map(|peer| {
            target(
                package.peer_targets.get(&peer.local_name),
                &peer.target_name,
                &peer.target_version,
            )
        });
        queue.extend(
            dependencies
                .chain(peers)
                .flatten()
                .filter(|&next| !is_copy[next] && !reached.contains(&next)),
        );
    }
    reached
}

pub(super) fn merge_workspace_member_links(
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    links: impl IntoIterator<Item = WorkspaceMemberLink>,
) {
    let canonicalize_path = crate::workspace_discovery_cache::canonicalize_or_original;
    let mut existing: HashMap<(String, PathBuf), usize> = workspace_member_deps
        .iter()
        .enumerate()
        .map(|(index, member)| {
            (
                (
                    member.link_name.clone(),
                    canonicalize_path(&member.source_dir),
                ),
                index,
            )
        })
        .collect();

    for entry in links {
        let key = (
            entry.link_name.clone(),
            canonicalize_path(&entry.source_dir),
        );
        if let Some(&index) = existing.get(&key) {
            workspace_member_deps[index].optional &= entry.optional;
        } else {
            existing.insert(key, workspace_member_deps.len());
            workspace_member_deps.push(entry);
        }
    }
}

///
///
/// Walk root deps for `file:` / `link:` specs whose target realpaths
/// to a workspace member. For each match: REMOVE the entry from
/// `deps` (so the resolver / lockfile fast-path doesn't see a "root
/// dep with no lockfile entry"), and APPEND a `WorkspaceMemberLink`
/// to `workspace_member_deps` under the consumer's local name (so
/// `link_workspace_members` plants `node_modules/<local>` at the
/// project root).
///
/// Pre-the invariant the dedupe lived inside
/// `pre_resolve_non_registry_deps`, which only runs on the ONLINE
/// install path. The offline path bailed because:
/// - `try_lockfile_fast_path`'s "every root dep has a lockfile
///   entry" check failed (the -deduped dep was never written to
///   the lockfile during the online run).
/// - Without the user saw the misleading "—offline requires a
///   lockfile" error even though their lockfile existed and was
///   fresh.
///
/// Running this pre-pass BEFORE the offline/online dispatch makes
/// both modes converge on the same `(deps, workspace_member_deps)`
/// shape. The online path's pre_resolve still runs dedupe on
/// transitive file:/link: deps inside member manifests — that
/// branch is unchanged because it operates one layer deeper.
///
/// Dedupe key for `workspace_member_deps`: `(local_name, canonical
/// source_dir)`. Aliased references where two distinct local names
/// resolve to the same member source dir get distinct entries so
/// each gets its own `node_modules/<local>` symlink.
pub(super) fn pre_extract_file_link_workspace_members(
    deps: &mut HashMap<String, String>,
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    members: &WorkspaceMemberIndex,
    project_dir: &Path,
    json_output: bool,
) {
    pre_extract_file_link_workspace_members_with(
        deps,
        workspace_member_deps,
        members,
        project_dir,
        json_output,
        crate::workspace_discovery_cache::canonicalize_cached,
    );
}

pub(super) fn pre_extract_file_link_workspace_members_with(
    deps: &mut HashMap<String, String>,
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    members: &WorkspaceMemberIndex,
    project_dir: &Path,
    json_output: bool,
    canonicalize: impl Fn(&Path) -> std::io::Result<PathBuf>,
) {
    if members.members().is_empty() {
        return;
    }
    // Every importer of a recursive workspace install runs this, so
    // canonicalizing all members up front costs members² `realpath`s
    // even though most importers declare no `file:` / `link:` deps.
    let mut local_path_deps = deps
        .iter()
        .filter_map(|(local_name, raw)| {
            let path = lpm_resolver::specifier::local_file_specifier_path(raw)
                .or_else(|| raw.strip_prefix("link:"))
                .or_else(|| lpm_workspace::workspace_relative_path(raw))?;
            Some((local_name, raw, path))
        })
        .peekable();
    if local_path_deps.peek().is_none() {
        return;
    }
    // Canonicalize where possible; fall back to the lexical path on
    // error (EACCES, ENOENT on intermediate components, broken symlink
    // somewhere in the chain). **Invariant invariant — the fallback
    // is deliberately safe in one direction only:** a non-canonicalizable
    // path can't match a successfully-canonicalized member's path
    // (different shape), so dedupe correctly skips it and the dep
    // flows through normal pre_resolve as a directory-source
    // InstallPackage. Worst case is a duplicate symlink (member + extra
    // wrapper at the same name), never a missing dep. Tightening this
    // to a hard error would break workspaces whose members live behind
    // permission-restricted intermediate dirs (rare but real on
    // monorepo CI).
    let canonicalize_path = |p: &Path| canonicalize(p).unwrap_or_else(|_| p.to_path_buf());

    let mut to_remove: Vec<(String, WorkspaceMemberLink, String)> = Vec::new();
    for (local_name, raw, path_str) in local_path_deps {
        let abs = project_dir.join(path_str);
        let Ok(realpath) = canonicalize(&abs) else {
            continue;
        };
        // Only `file:` deps that target a directory participate in
        // (file: tarballs are content-integrity-locked, never workspace
        // members). `link:` always targets a directory.
        if lpm_resolver::specifier::local_file_specifier_path(raw).is_some() {
            let Ok(meta) = std::fs::metadata(&realpath) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
        }
        let Some(matched) = members.at_canonical_dir(&realpath, &canonicalize) else {
            continue;
        };
        to_remove.push((
            local_name.clone(),
            WorkspaceMemberLink {
                name: matched.name.clone(),
                link_name: local_name.clone(),
                version: matched.version.clone(),
                package_dir: matched.package_dir.clone(),
                source_dir: matched.source_dir.clone(),
                optional: false,
            },
            raw.clone(),
        ));
    }
    if to_remove.is_empty() {
        return;
    }
    to_remove.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    // Apply the extraction: remove the dep + push the member link
    // (deduped against existing workspace_member_deps).
    let mut seen: std::collections::HashSet<(String, PathBuf)> = workspace_member_deps
        .iter()
        .map(|m| (m.link_name.clone(), canonicalize_path(&m.source_dir)))
        .collect();
    for (dep_name, member_link, raw_spec) in to_remove {
        deps.remove(&dep_name);
        let key = (
            member_link.link_name.clone(),
            canonicalize_path(&member_link.source_dir),
        );
        if seen.insert(key) {
            if !json_output {
                let dep_name = lpm_common::sanitize_terminal_inline(&dep_name);
                let raw_spec = lpm_common::sanitize_terminal_inline(&raw_spec);
                let member_name = lpm_common::sanitize_terminal_inline(&member_link.name);
                output::info(&format!(
                    "note: file/link dep '{dep_name}' ({raw_spec}) resolves to workspace \
                     member '{member_name}'; using workspace symlink instead",
                ));
            }
            workspace_member_deps.push(member_link);
        }
    }
}

/// Check the `engines.node` of the members the project links against
/// `policy`: one it rejects fails the install when the member is required,
/// and is left out when it is optional.
pub(super) fn enforce_required_workspace_member_engines(
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    policy: &crate::engine_check::DependencyEnginePolicy,
) -> Result<(), LpmError> {
    let mut kept = Vec::with_capacity(workspace_member_deps.len());
    for member in workspace_member_deps.drain(..) {
        let Some(required) = read_pkg_json_node_engine(
            member.resolution_dir(),
            &format!("workspace member at {}", member.resolution_dir().display()),
        )?
        else {
            kept.push(member);
            continue;
        };
        if policy.enforce_dependency(&member.name, &member.version, &required, member.optional)? {
            kept.push(member);
        }
    }
    *workspace_member_deps = kept;
    Ok(())
}

pub(super) fn filter_optional_workspace_member_links(
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
) -> usize {
    let original_len = workspace_member_deps.len();
    workspace_member_deps.retain(|member| !member.optional);
    original_len - workspace_member_deps.len()
}

#[derive(Clone)]
pub(super) struct RecursiveTarget {
    /// Set by a target whose install record is withheld (see
    /// [`WithheldInstallRecord`]).
    install_records_withheld: Arc<std::sync::atomic::AtomicBool>,
    /// Where the target's install leaves its member bin shims for the
    /// recursive install to put in place later.
    member_bins: Option<DeferredMemberBins>,
}

impl RecursiveTarget {
    pub(super) fn new(install_records_withheld: Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            install_records_withheld,
            member_bins: None,
        }
    }

    /// The target leaves its member bin shims to `member_bins`.
    pub(super) fn deferring_member_bins(mut self, member_bins: DeferredMemberBins) -> Self {
        self.member_bins = Some(member_bins);
        self
    }
}

/// The member bin shims a project's install leaves for later, when the
/// members it links may still be building their bins: the members its last
/// linking pass linked.
#[derive(Clone)]
pub(super) struct DeferredMemberBins {
    project_dir: PathBuf,
    plan: Arc<std::sync::Mutex<Option<lpm_linker::v2::WorkspaceMemberBinPlan>>>,
}

impl DeferredMemberBins {
    pub(super) fn new(project_dir: &Path) -> Self {
        Self {
            project_dir: project_dir.to_path_buf(),
            plan: Arc::default(),
        }
    }

    /// Keep `linked` for later, when this is the project's install.
    fn keep(&self, project_dir: &Path, linked: &[&WorkspaceMemberLink]) -> bool {
        if !lpm_workspace::is_same_directory(&self.project_dir, project_dir) {
            return false;
        }
        let sources: Vec<lpm_linker::v2::WorkspaceMemberBinSource<'_>> = linked
            .iter()
            .map(|member| lpm_linker::v2::WorkspaceMemberBinSource {
                link_name: &member.link_name,
                folder: &member.source_dir,
            })
            .collect();
        *self
            .plan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(
            lpm_linker::v2::WorkspaceMemberBinPlan::new(project_dir, &sources),
        );
        true
    }

    /// Put in place the shims the project's install left, if it linked
    /// members, `missing` deciding whether a bin not built yet is reported.
    /// A member is read again only when `reread` picks its folder (it has
    /// finished since), or, when reporting, if it lacked a script before.
    /// The plan stays, so a later pass can add the bins built since. A
    /// project whose install found it up to date linked nothing; its shims
    /// go in again from its record of the bins it left out, once a member
    /// has built one of them.
    pub(super) fn link(
        &self,
        missing: lpm_linker::v2::MissingBinTarget,
        reread: impl Fn(&Path) -> bool,
    ) -> Result<(), LpmError> {
        let mut plan = self
            .plan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let linked = match plan.as_mut() {
            Some(plan) => plan.link(missing, reread),
            None => {
                lpm_linker::v2::relink_workspace_member_bins_from_record(&self.project_dir, missing)
            }
        };
        linked.map(drop).map_err(|error| {
            LpmError::Workspace(format!("failed to link workspace member bins: {error}"))
        })
    }
}

/// The workspace projects this command installs, and the folders its
/// installs linked from a package in their graphs (a member a registry
/// package depends on or peers on), each of which needs its own install.
/// Projects are named by their canonical package directories.
#[derive(Default)]
struct MemberInstalls {
    depth: usize,
    installed: HashSet<PathBuf>,
    reached: BTreeSet<PathBuf>,
}

static MEMBER_INSTALLS: std::sync::LazyLock<std::sync::Mutex<MemberInstalls>> =
    std::sync::LazyLock::new(Default::default);

fn member_installs() -> std::sync::MutexGuard<'static, MemberInstalls> {
    MEMBER_INSTALLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Held by every install of a project, and by every recursive install,
/// while it runs: the record of [`MemberInstalls`] lasts until the
/// outermost one finishes, which installs the members the others reached.
pub(super) struct MemberInstallScope {
    outermost: bool,
}

impl MemberInstallScope {
    pub(super) fn enter() -> Self {
        let mut installs = member_installs();
        installs.depth += 1;
        Self {
            outermost: installs.depth == 1,
        }
    }

    /// Whether this is the command's outermost install, the one that
    /// installs the members its installs reached once they finish.
    pub(super) fn is_outermost(&self) -> bool {
        self.outermost
    }
}

impl Drop for MemberInstallScope {
    fn drop(&mut self) {
        let mut installs = member_installs();
        installs.depth -= 1;
        if installs.depth == 0 {
            *installs = MemberInstalls::default();
        }
    }
}

/// Record that this command installs the project at `project_dir`.
pub(super) fn note_installed_project(project_dir: &Path) {
    let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    COMMAND_INSTALLED_PROJECTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(project.clone());
    member_installs().installed.insert(project);
}

/// Record that a replay inside the current [`MemberInstallScope`] relinks
/// the project at `project_dir`. Unlike [`note_installed_project`], the
/// command doesn't count the project as installed afterwards, so a later
/// refresh of another member's copy in it still runs.
pub(super) fn note_replayed_project(project_dir: &Path) {
    let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    member_installs().installed.insert(project);
}

/// Every project this command's installs installed, kept after they end.
static COMMAND_INSTALLED_PROJECTS: std::sync::LazyLock<std::sync::Mutex<HashSet<PathBuf>>> =
    std::sync::LazyLock::new(Default::default);

/// Whether one of this command's installs installed the project at
/// `project_dir`.
pub fn installed_by_this_command(project_dir: &Path) -> bool {
    COMMAND_INSTALLED_PROJECTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&crate::workspace_discovery_cache::canonicalize_or_original(
            project_dir,
        ))
}

/// Whether this command installs, or installed, the project at the
/// canonical `project_dir`.
pub(super) fn project_installed_by_command(project_dir: &Path) -> bool {
    member_installs().installed.contains(project_dir)
}

/// Record that an install linked the workspace members whose folders,
/// package or publish, are `dirs` (canonical), from packages in its graph.
pub(super) fn note_graph_linked_members(dirs: impl IntoIterator<Item = PathBuf>) {
    let mut installs = member_installs();
    for dir in dirs {
        if !installs.installed.contains(&dir) {
            installs.reached.insert(dir);
        }
    }
}

/// The folders installs linked from their graphs since the last call; the
/// caller maps each to its project and skips those the command installed.
pub(super) fn take_graph_linked_member_dirs() -> Vec<PathBuf> {
    std::mem::take(&mut member_installs().reached)
        .into_iter()
        .collect()
}

/// Serializes the installs of linked members a command starts outside the
/// recursive engine, so two installs of one command never install the same
/// member at once (an add to several members runs their installs side by
/// side).
pub(super) static LINKED_MEMBER_INSTALLS: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Projects whose install record is withheld (see [`WithheldInstallRecord`]),
/// and how many there are, so an install with none takes no lock.
static WITHHELD_INSTALL_RECORDS: std::sync::LazyLock<std::sync::Mutex<HashSet<PathBuf>>> =
    std::sync::LazyLock::new(Default::default);
static WITHHELD_INSTALL_RECORD_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Keeps an install that replays a lockfile recording workspace members as
/// copies, which it links to their directories instead, from being recorded
/// as up to date, so the next install rewrites `lpm.lock` (see
/// [`withhold_install_record`]). An install that fails records nothing and
/// leaves the earlier record as it is. A recursive install it belongs to
/// writes no workspace record.
pub(super) struct WithheldInstallRecord {
    project_dir: PathBuf,
}

impl WithheldInstallRecord {
    pub(super) fn new(project_dir: &Path) -> Self {
        WITHHELD_INSTALL_RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(project_dir.to_path_buf());
        WITHHELD_INSTALL_RECORD_COUNT.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Some(target) = recursive_target() {
            target
                .install_records_withheld
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Self {
            project_dir: project_dir.to_path_buf(),
        }
    }
}

impl Drop for WithheldInstallRecord {
    fn drop(&mut self) {
        WITHHELD_INSTALL_RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.project_dir);
        WITHHELD_INSTALL_RECORD_COUNT.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Mark the enclosing recursive workspace install (if any) so it withholds
/// writing a fresh workspace sync-noop record (for example, when an optional
/// download failed transiently or a manifest changed concurrently).
pub(super) fn mark_recursive_install_records_withheld() {
    if let Some(target) = recursive_target() {
        target
            .install_records_withheld
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Whether the install of `project_dir` that is finishing must not be
/// recorded as up to date (see [`WithheldInstallRecord`]). If so, removes the
/// project's earlier record.
pub(super) fn withhold_install_record(project_dir: &Path) -> bool {
    if WITHHELD_INSTALL_RECORD_COUNT.load(std::sync::atomic::Ordering::Acquire) == 0
        || !WITHHELD_INSTALL_RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(project_dir)
    {
        return false;
    }
    let _ = std::fs::remove_file(project_dir.join(".lpm").join("install-hash"));
    crate::install_state::remove_omit_install_state(project_dir);
    true
}

tokio::task_local! {
    static RECURSIVE_TARGET: RecursiveTarget;
}

/// Run a target's install as part of a recursive install, which installs the
/// workspace members it depends on itself.
pub(super) async fn as_recursive_target<F: std::future::Future>(
    target: RecursiveTarget,
    future: F,
) -> F::Output {
    RECURSIVE_TARGET.scope(target, future).await
}

fn recursive_target() -> Option<RecursiveTarget> {
    RECURSIVE_TARGET.try_with(RecursiveTarget::clone).ok()
}

/// Whether this install runs as a target of a recursive install.
pub(crate) fn in_recursive_install() -> bool {
    RECURSIVE_TARGET.try_with(|_| ()).is_ok()
}

/// What [`link_workspace_members`] linked into the project's own
/// `node_modules`.
#[derive(Debug, Default)]
pub(super) struct WorkspaceLinks {
    pub(super) linked: usize,
    /// Own peers left out because the install placed a package under their
    /// name.
    pub(super) occupied_peers: Vec<String>,
}

impl WorkspaceLinks {
    /// Warn about the own peers left out. Only the install's first linking
    /// pass reports, so a relink doesn't repeat it.
    pub(super) fn report(&self, project_name: Option<&str>, project_dir: &Path, json_output: bool) {
        for name in &self.occupied_peers {
            report_workspace_link_warning(
                format!(
                    "not linking peer {name} of {}: {} holds a package the install placed there",
                    project_name.unwrap_or("this project"),
                    project_dir.join("node_modules").join(name).display(),
                ),
                json_output,
            );
        }
    }
}

/// Symlink workspace member dependencies, and the project's own workspace
/// peers (see [`own_workspace_peer_links`]), into
/// `<project_dir>/node_modules/<name>`. An own peer holds its name there over
/// a member link to another member, which comes from a dependency the install
/// leaves out or from a dependency's own dependencies, and replaces a link
/// under its name, but never a package the install placed there.
///
/// Each linked member resolves its own dependencies from its own
/// `node_modules`, which its own install provides (see
/// [`super::member_closure`]).
///
/// Called AFTER `link_packages` (or `link_packages_hoisted`) so that the
/// linker's stale-symlink cleanup pass — which removes any
/// `node_modules/<name>` entry not in `direct_names` — has already run. Our
/// workspace symlinks are not in `direct_names` because workspace members are
/// stripped from `deps` before resolution by [`extract_workspace_protocol_deps`],
/// so they would be wiped on every install if we created them BEFORE the
/// linker. The post-link order also means the helper has to be idempotent
/// across re-runs (it cleans any pre-existing entry at the link path).
pub(super) fn link_workspace_members(
    project_dir: &Path,
    members: &[WorkspaceMemberLink],
    own_peers: &OwnWorkspacePeers,
) -> Result<WorkspaceLinks, LpmError> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten();
    let is_root = workspace
        .as_deref()
        .is_some_and(|workspace| lpm_workspace::is_same_directory(&workspace.root, project_dir));
    if is_root && let Some(workspace) = &workspace {
        clear_root_member_links(&workspace.root)?;
    }
    if members.is_empty() && own_peers.links.is_empty() {
        link_member_bins(project_dir, &[])?;
        return Ok(WorkspaceLinks::default());
    }

    let node_modules = project_dir.join("node_modules");
    std::fs::create_dir_all(&node_modules).map_err(LpmError::Io)?;
    let plain_peers: HashSet<&str> = own_peers
        .links
        .iter()
        .map(|peer| peer.link_name.as_str())
        .collect();
    let peer_named = |name: &str| plain_peers.contains(name);
    let mut links = WorkspaceLinks::default();
    let mut linked: Vec<&WorkspaceMemberLink> =
        Vec::with_capacity(members.len() + own_peers.links.len());
    for member in members {
        if peer_named(&member.link_name)
            || own_peers.store_names.contains(&member.link_name)
            || own_peers.declared.hold_against(member)
        {
            continue;
        }
        link_member(&node_modules, member)?;
        linked.push(member);
        links.linked += 1;
    }
    for peer in &own_peers.links {
        if node_modules
            .join(&peer.link_name)
            .symlink_metadata()
            .is_ok_and(|metadata| !lpm_common::is_symlink_or_junction(&metadata))
        {
            links.occupied_peers.push(peer.link_name.clone());
            continue;
        }
        link_member(&node_modules, peer)?;
        linked.push(peer);
        links.linked += 1;
    }
    link_member_bins(project_dir, &linked)?;
    // A recursive install records which targets left bins out as it finishes;
    // any other install that leaves one out makes that record stale.
    if !in_recursive_install()
        && let Some(workspace) = &workspace
        && lpm_linker::v2::workspace_member_bins_recorded(project_dir)
    {
        super::sync_noop::remove_workspace_sync_noop_state(&workspace.root);
    }
    Ok(links)
}

/// Put the `.bin` shims of the members `linked` in place, and take away
/// those of members the project no longer links. When the recursive install
/// defers them (see [`DeferredMemberBins`]), the shims whose bins exist go
/// in place now and the rest once the members have built them.
fn link_member_bins(project_dir: &Path, linked: &[&WorkspaceMemberLink]) -> Result<(), LpmError> {
    if let Some(deferred) = recursive_target().and_then(|target| target.member_bins)
        && deferred.keep(project_dir, linked)
    {
        return deferred.link(lpm_linker::v2::MissingBinTarget::Skip, |_| false);
    }
    let sources: Vec<lpm_linker::v2::WorkspaceMemberBinSource<'_>> = linked
        .iter()
        .map(|member| lpm_linker::v2::WorkspaceMemberBinSource {
            link_name: &member.link_name,
            folder: &member.source_dir,
        })
        .collect();
    lpm_linker::v2::link_workspace_member_bins(project_dir, &sources)
        .map(drop)
        .map_err(|error| {
            LpmError::Workspace(format!("failed to link workspace member bins: {error}"))
        })
}

fn link_member(node_modules: &Path, member: &WorkspaceMemberLink) -> Result<(), LpmError> {
    lpm_linker::link_workspace_member(node_modules, &member.link_name, &member.source_dir).map_err(
        |e| {
            LpmError::Workspace(format!(
                "failed to link workspace member {}: {e}",
                member.link_name
            ))
        },
    )
}

/// The record an earlier LPM CLI kept, in the workspace root's state
/// directory, of the member links installs without the root made in the
/// root's `node_modules`.
const ROOT_MEMBER_LINKS_FILE: &str = "workspace-root-links.json";

/// The root's own install reconciles its `node_modules`, so the record of
/// member links made there without it has nothing left to track.
fn clear_root_member_links(workspace_root: &Path) -> Result<(), LpmError> {
    let record = lpm_common::project_state_dir(workspace_root).join(ROOT_MEMBER_LINKS_FILE);
    if record
        .symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(());
    }
    let root = cap_std::fs::Dir::open_ambient_dir(workspace_root, cap_std::ambient_authority())
        .map_err(LpmError::Io)?;
    let state_dir =
        lpm_common::ensure_project_state_dir_in(&root, workspace_root).map_err(LpmError::Io)?;
    match state_dir.remove_file(ROOT_MEMBER_LINKS_FILE) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LpmError::Io(error)),
    }
}
