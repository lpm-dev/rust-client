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
    pub(super) direct_workspace_member_deps: Vec<WorkspaceMemberLink>,
    pub(super) own_workspace_peers: OwnWorkspacePeers,
    pub(super) all_workspace_members: Vec<WorkspaceMemberLink>,
    pub(super) catalog_resolutions: Vec<lpm_workspace::CatalogProtocolResolution>,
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

    let (mut workspace_member_deps, catalog_resolutions) = if let Some(ref ws) = workspace {
        let extracted = extract_workspace_protocol_deps(deps, ws)?;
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

    let all_workspace_members = all_workspace_members(workspace.as_deref())?;
    let semver_workspace_members =
        extract_matching_workspace_semver_deps(deps, &all_workspace_members);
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
        &all_workspace_members,
        project_dir,
        json_output,
    );
    // A member the project requires as a peer is required, though the project
    // lists it in `optionalDependencies` too: the install keeps it under
    // every omit policy, and its own optional dependencies stay optional.
    let required_peer_selects = |member: &WorkspaceMemberLink| {
        let Some(workspace) = workspace.as_deref() else {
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
    // A member only a dev dependency declares stays out of an install that
    // omits dev dependencies, as the packages the resolver finds do.
    if omit_policy.dev {
        workspace_member_deps.retain(|member| {
            pkg.dependencies.contains_key(&member.link_name)
                || pkg.optional_dependencies.contains_key(&member.link_name)
        });
    }
    let own_workspace_peers = match workspace.as_deref() {
        Some(workspace) => {
            let (links, warnings) = if pkg.peer_dependencies.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                own_workspace_peer_links(
                    pkg,
                    workspace,
                    &members_by_name(&all_workspace_members),
                    omit_policy,
                )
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
    let _ = requested_v2_mode;
    let direct_workspace_member_deps: Vec<WorkspaceMemberLink> = Vec::new();
    let mut own_workspace_peers = own_workspace_peers;
    own_workspace_peers.store_names = store_entry_names(&direct_workspace_member_deps);
    // A member installed from the store isn't also linked to its directory,
    // unless it needs its unbuilt publish projection.
    workspace_member_deps
        .retain(|member| !own_workspace_peers.store_names.contains(&member.link_name));

    Ok(WorkspaceInstallContext {
        workspace,
        workspace_member_deps,
        direct_workspace_member_deps,
        own_workspace_peers,
        all_workspace_members,
        catalog_resolutions,
    })
}

/// The canonical directories, package and publish, of the workspace members
/// the install links to their directories rather than from the store.
pub(super) fn linked_member_dirs(
    all_workspace_members: &[WorkspaceMemberLink],
    store_names: &HashSet<String>,
) -> HashSet<PathBuf> {
    let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
    all_workspace_members
        .iter()
        .filter(|member| !store_names.contains(&member.link_name))
        .flat_map(|member| {
            [
                canonicalize(&member.package_dir),
                canonicalize(&member.source_dir),
            ]
        })
        .collect()
}

/// [`linked_member_dirs`] for the install of `project_dir` whose graph is
/// `packages`, read only when a package there is a local folder that could
/// be one of them.
pub(super) fn linked_member_dirs_for_packages(
    project_dir: &Path,
    packages: &[InstallPackage],
) -> HashSet<PathBuf> {
    let has_local_folder = packages.iter().any(|package| {
        matches!(
            package.source_kind(),
            Ok(lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. })
        )
    });
    if !has_local_folder {
        return HashSet::new();
    }
    let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()
    else {
        return HashSet::new();
    };
    all_workspace_members(Some(&workspace))
        .map(|members| linked_member_dirs(&members, &HashSet::new()))
        .unwrap_or_default()
}

/// Report that `lpm.lock` records `members` as copies, which an install that
/// replays it links to their directories instead.
pub(super) fn report_linked_member_copies(members: &[String], json_output: bool) {
    report_workspace_link_warning(
        format!(
            "lpm.lock records workspace {} {} as {}, which this install links to {} directories instead; run `lpm install` and commit lpm.lock",
            if members.len() == 1 {
                "member"
            } else {
                "members"
            },
            members.join(", "),
            if members.len() == 1 {
                "a copy"
            } else {
                "copies"
            },
            if members.len() == 1 { "its" } else { "their" },
        ),
        json_output,
    );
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

/// The names of the members a virtual-store install links from the store:
/// every store entry except one that needs its unbuilt publish projection,
/// which keeps a plain link to that directory.
fn store_entry_names(direct_members: &[WorkspaceMemberLink]) -> HashSet<String> {
    direct_members
        .iter()
        .filter(|member| !member.needs_publish_projection_link())
        .map(|member| member.link_name.clone())
        .collect()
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
                let local_dir = spec
                    .strip_prefix("file:")
                    .or_else(|| spec.strip_prefix("link:"))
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

fn version_satisfies(version: &str, raw_specifier: &str) -> bool {
    let Ok(lpm_resolver::Specifier::SemverRange(raw_range)) =
        lpm_resolver::Specifier::parse(raw_specifier)
    else {
        return false;
    };
    let (Ok(range), Ok(version)) = (
        lpm_resolver::NpmRange::parse(&raw_range),
        lpm_resolver::NpmVersion::parse(version),
    ) else {
        return false;
    };
    range.satisfies(&version)
}

/// The project's own workspace peers, which every install of the project
/// links into its own `node_modules`, and the names no member link replaces
/// there.
#[derive(Debug, Default)]
pub(super) struct OwnWorkspacePeers {
    pub(super) links: Vec<WorkspaceMemberLink>,
    /// The names the project declares.
    pub(super) declared: DeclaredNames,
    /// Names a virtual-store install links from the store.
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
    pkg: &lpm_workspace::PackageJson,
    workspace: &lpm_workspace::Workspace,
    members_by_name: &MembersByName<'_>,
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
        let member = members_by_name.get(name).copied();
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
            let Some(member) = member else {
                leave_out(&format_args!("{range} names no workspace member"));
                continue;
            };
            if let Err(reason) =
                lpm_workspace::validate_workspace_protocol_version(name, range, &member.version)
            {
                leave_out(&reason);
                continue;
            }
            member
        } else {
            match member {
                Some(member) if member_satisfies_semver_range(member, range) => member,
                _ => continue,
            }
        };
        links.push(WorkspaceMemberLink {
            optional,
            ..linked.clone()
        });
    }
    (links, warnings)
}

/// Workspace members by package name.
pub(super) type MembersByName<'a> = HashMap<&'a str, &'a WorkspaceMemberLink>;

pub(super) fn members_by_name(all_workspace_members: &[WorkspaceMemberLink]) -> MembersByName<'_> {
    all_workspace_members
        .iter()
        .map(|member| (member.name.as_str(), member))
        .collect()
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
        let version = package.version.as_deref().unwrap_or("0.0.0");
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

fn linkable_workspace_packages(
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
        let version = package.version.as_deref().unwrap_or("0.0.0");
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
            && package.version.as_deref().unwrap_or("0.0.0") == package_version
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
pub(crate) enum MemberMutation {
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
pub(crate) fn confirm_multi_member_mutation(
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
        .filter(|(_, range)| range.starts_with("workspace:"))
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
        let (package, package_dir) = linkable_workspace_packages(workspace)
            .find(|(package, _)| package.name.as_deref() == Some(name.as_str()))
            .ok_or_else(|| {
                let mut available: Vec<&str> = linkable_workspace_packages(workspace)
                    .filter_map(|(package, _)| package.name.as_deref())
                    .collect();
                available.sort();
                let available_str = if available.is_empty() {
                    "(none)".to_string()
                } else {
                    available.join(", ")
                };
                LpmError::Workspace(format!(
                    "{range} references package '{name}' which is not a workspace member. \
                     Available members: {available_str}"
                ))
            })?;

        let version = package.version.as_deref().unwrap_or("0.0.0").to_string();
        validate_workspace_package_identity(name, &version)?;
        lpm_workspace::validate_workspace_protocol_version(name, range, &version)
            .map_err(LpmError::Workspace)?;
        let source_dir = workspace_package_link_source(package, package_dir)?;

        extracted.push(WorkspaceMemberLink {
            name: name.clone(),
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

pub(super) fn extract_matching_workspace_semver_deps(
    deps: &mut HashMap<String, String>,
    workspace_members: &[WorkspaceMemberLink],
) -> Vec<WorkspaceMemberLink> {
    if deps.is_empty() || workspace_members.is_empty() {
        return Vec::new();
    }

    let members_by_name: HashMap<&str, &WorkspaceMemberLink> = workspace_members
        .iter()
        .map(|member| (member.name.as_str(), member))
        .collect();
    let mut matching_names = Vec::new();

    for (name, raw_specifier) in deps.iter() {
        if members_by_name
            .get(name.as_str())
            .is_some_and(|member| member_satisfies_semver_range(member, raw_specifier))
        {
            matching_names.push(name.clone());
        }
    }

    matching_names.sort_unstable();
    let mut extracted = Vec::with_capacity(matching_names.len());
    for name in matching_names {
        deps.remove(&name);
        extracted.push((*members_by_name[&name.as_str()]).clone());
    }
    extracted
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
    if member.name != name {
        return false;
    }
    let Ok(resolved) = lpm_workspace::resolve_catalog_reference(name, raw_range, catalogs) else {
        return false;
    };
    let range = resolved.unwrap_or(raw_range);
    if range.starts_with("workspace:") {
        lpm_workspace::validate_workspace_protocol_version(name, range, &member.version).is_ok()
    } else {
        member_satisfies_semver_range(member, range)
    }
}

/// Whether `raw_specifier` is a semver range `member`'s version satisfies.
fn member_satisfies_semver_range(member: &WorkspaceMemberLink, raw_specifier: &str) -> bool {
    version_satisfies(&member.version, raw_specifier)
}

pub(super) fn workspace_member_cache_info(
    member: &WorkspaceMemberLink,
) -> Result<Option<lpm_resolver::CachedPackageInfo>, LpmError> {
    let Ok(version) = lpm_resolver::NpmVersion::parse(&member.version) else {
        return Ok(None);
    };
    let pkg_json_path = member.resolution_dir().join("package.json");
    let Ok(pkg) = lpm_workspace::read_package_json(&pkg_json_path) else {
        return Ok(None);
    };
    let mut dependencies =
        HashMap::with_capacity(pkg.dependencies.len() + pkg.optional_dependencies.len());
    let mut aliases = HashMap::new();
    let mut optional_names = HashSet::with_capacity(pkg.optional_dependencies.len());
    {
        let mut insert_dependency = |local_name: String,
                                     raw_specifier: String|
         -> Result<(), LpmError> {
            let effective_specifier =
                    lpm_resolver::normalize_jsr_dependency(&local_name, &raw_specifier)
                        .map_err(|error| {
                            LpmError::Workspace(format!(
                                "workspace member `{}` dependency `{local_name}` has invalid spec `{}` in {}: {}",
                                member.name,
                                lpm_resolver::spec_without_url_secrets(&raw_specifier),
                                pkg_json_path.display(),
                                error.reason(),
                            ))
                        })?
                        .unwrap_or(raw_specifier);

            if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(&effective_specifier) {
                aliases.insert(local_name.clone(), alias.target);
                dependencies.insert(local_name, alias.range);
            } else {
                dependencies.insert(local_name, effective_specifier);
            }
            Ok(())
        };
        for (name, specifier) in pkg.dependencies {
            insert_dependency(name, specifier)?;
        }
        for (name, specifier) in pkg.optional_dependencies {
            optional_names.insert(name.clone());
            insert_dependency(name, specifier)?;
        }
    }

    let mut peer_deps_for_version = HashMap::with_capacity(pkg.peer_dependencies.len());
    let mut peer_aliases = HashMap::new();
    for (local_name, raw_specifier) in pkg.peer_dependencies {
        let effective_specifier = lpm_resolver::normalize_jsr_dependency(&local_name, &raw_specifier)
            .map_err(|error| {
                LpmError::Workspace(format!(
                    "workspace member `{}` peer dependency `{local_name}` has invalid spec `{}` in {}: {}",
                    member.name,
                    lpm_resolver::spec_without_url_secrets(&raw_specifier),
                    pkg_json_path.display(),
                    error.reason(),
                ))
            })?
            .unwrap_or(raw_specifier);
        if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(&effective_specifier) {
            peer_aliases.insert(local_name.clone(), alias.target);
            peer_deps_for_version.insert(local_name, alias.range);
        } else {
            peer_deps_for_version.insert(local_name, effective_specifier);
        }
    }
    let optional_peers: HashSet<String> = pkg
        .peer_dependencies_meta
        .into_iter()
        .filter_map(|(name, metadata)| metadata.optional.then_some(name))
        .collect();
    let manifest_dependencies = dependencies
        .into_iter()
        .map(|(name, range)| lpm_resolver::ManifestDependency {
            alias: aliases.remove(&name),
            optional: optional_names.contains(&name),
            name,
            range,
            bundled: false,
        })
        .collect();
    let manifest_peers = peer_deps_for_version
        .into_iter()
        .map(|(name, range)| lpm_resolver::ManifestPeerDependency {
            alias: peer_aliases.remove(&name),
            optional: optional_peers.contains(&name),
            name,
            range,
        })
        .collect();
    let manifest = lpm_resolver::ManifestVersion {
        version: version.clone(),
        dependencies: manifest_dependencies,
        peer_dependencies: manifest_peers,
        node_engine: pkg.engines.get("node").cloned(),
        platform: None,
        dist: lpm_resolver::CachedDistInfo::default(),
    };

    Ok(Some(
        lpm_resolver::CachedPackageInfo::from_manifest_versions(
            Some("1970-01-01T00:00:00.000Z".to_string()),
            true,
            false,
            HashSet::new(),
            HashSet::from([version]),
            true,
            None,
            vec![manifest],
        ),
    ))
}

pub(super) fn seed_workspace_resolver_cache(
    shared_cache: &lpm_resolver::SharedCache,
    members: &[WorkspaceMemberLink],
) -> Result<(), LpmError> {
    for member in members {
        let Some(info) = workspace_member_cache_info(member)? else {
            continue;
        };
        let key = lpm_resolver::CanonicalKey::from_dep_name(&member.name);
        shared_cache.insert(key, Arc::new(info));
    }
    Ok(())
}

pub(super) fn validate_workspace_self_dependencies(
    pkg: &lpm_workspace::PackageJson,
    install_deps: &mut HashMap<String, String>,
) -> Result<(), LpmError> {
    let Some(package_name) = pkg.name.as_deref() else {
        return Ok(());
    };

    for (section, deps) in [
        ("dependencies", &pkg.dependencies),
        ("peerDependencies", &pkg.peer_dependencies),
        ("optionalDependencies", &pkg.optional_dependencies),
    ] {
        let Some(spec) = deps.get(package_name) else {
            continue;
        };
        if spec.starts_with("workspace:") {
            return Err(LpmError::Workspace(format!(
                "workspace member `{package_name}` depends on itself via {section}.{package_name} = `{spec}`"
            )));
        }
    }

    if !pkg.dependencies.contains_key(package_name)
        && pkg
            .dev_dependencies
            .get(package_name)
            .is_some_and(|spec| spec.starts_with("workspace:"))
    {
        install_deps.remove(package_name);
    }

    Ok(())
}

pub(super) fn workspace_member_source(project_dir: &Path, source_dir: &Path) -> String {
    let source_path =
        pathdiff::diff_paths(source_dir, project_dir).unwrap_or_else(|| source_dir.to_path_buf());
    let mut source = source_path.to_string_lossy().replace('\\', "/");
    if source.is_empty() {
        source.push('.');
    }
    format!("directory+{source}")
}

pub(super) fn rewrite_workspace_resolved_sources(
    packages: &mut [InstallPackage],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    workspace_members: &[WorkspaceMemberLink],
    project_dir: &Path,
) -> Result<(), LpmError> {
    if workspace_members.is_empty() {
        return Ok(());
    }
    let members_by_name: HashMap<&str, &WorkspaceMemberLink> = workspace_members
        .iter()
        .map(|member| (member.name.as_str(), member))
        .collect();

    for package in packages {
        let Some(member) = members_by_name.get(package.name.as_str()) else {
            continue;
        };
        let Ok(version) = lpm_resolver::NpmVersion::parse(&package.version) else {
            continue;
        };
        let canonical = CanonicalKey::from_dep_name(&package.name);
        let selected_from_workspace = resolver_cache
            .get(&canonical)
            .is_some_and(|info| info.workspace_versions.contains(&version));
        if !selected_from_workspace || package.version != member.version {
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

pub(super) fn append_workspace_links_from_local_packages(
    project_dir: &Path,
    packages: &[InstallPackage],
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    all_workspace_members: &[WorkspaceMemberLink],
    skip_workspace_members: &[WorkspaceMemberLink],
) {
    if all_workspace_members.is_empty()
        || !packages.iter().any(|package| {
            matches!(
                package.source_kind(),
                Ok(lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. })
            )
        })
    {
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

    for package in packages {
        let Some(candidates) =
            members_by_identity.get(&(package.name.as_str(), package.version.as_str()))
        else {
            continue;
        };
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
    all_workspace_members: &[WorkspaceMemberLink],
    project_dir: &Path,
    json_output: bool,
) {
    pre_extract_file_link_workspace_members_with(
        deps,
        workspace_member_deps,
        all_workspace_members,
        project_dir,
        json_output,
        crate::workspace_discovery_cache::canonicalize_cached,
    );
}

pub(super) fn pre_extract_file_link_workspace_members_with(
    deps: &mut HashMap<String, String>,
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    all_workspace_members: &[WorkspaceMemberLink],
    project_dir: &Path,
    json_output: bool,
    canonicalize: impl Fn(&Path) -> std::io::Result<PathBuf>,
) {
    if all_workspace_members.is_empty() {
        return;
    }
    // Every importer of a recursive workspace install runs this, so
    // canonicalizing all members up front costs members² `realpath`s
    // even though most importers declare no `file:` / `link:` deps.
    let mut local_path_deps = deps
        .iter()
        .filter_map(|(local_name, raw)| {
            let path = raw
                .strip_prefix("file:")
                .or_else(|| raw.strip_prefix("link:"))?;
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
    let canonical_members: Vec<(PathBuf, &WorkspaceMemberLink)> = all_workspace_members
        .iter()
        .map(|m| (canonicalize_path(&m.package_dir), m))
        .collect();

    let mut to_remove: Vec<(String, WorkspaceMemberLink, String)> = Vec::new();
    for (local_name, raw, path_str) in local_path_deps {
        let abs = project_dir.join(path_str);
        let Ok(realpath) = canonicalize(&abs) else {
            continue;
        };
        // Only `file:` deps that target a directory participate in
        // (file: tarballs are content-integrity-locked, never workspace
        // members). `link:` always targets a directory.
        if raw.starts_with("file:") {
            let Ok(meta) = std::fs::metadata(&realpath) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
        }
        let Some((_, matched)) = canonical_members.iter().find(|(p, _)| *p == realpath) else {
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

///
///
/// BFS over `workspace_member_deps` (the seed set: extracted top-
/// level + any / the invariant additions merged in by the caller),
/// reading each member's `package.json` and following its runtime
/// `workspace:` dependencies to targets in `all_workspace_members`.
/// New targets are appended to `workspace_member_deps` and enqueued
/// so chains like `root → foo (workspace:*) → bar (workspace:*) →
/// baz (workspace:*)` all end up root-linked. A consumed member's
/// `devDependencies` are not transitives; direct target development
/// dependencies have already been extracted into the seed set.
///
/// **Round 5 (online path)** added this BFS after pre_resolve +
/// merge of `additional_workspace_links`. **Round 6** factored it
/// into a helper so the offline path can run it too — pre-the invariant
/// `run_link_and_finish` received the EXTRACTED top-level slice
/// directly and missed transitive `workspace:` refs entirely. The
/// regression reproduced this with `lpm install --offline`: a workspace
/// where root depends on foo via `workspace:*` and foo's manifest
/// declares `bar: workspace:*` — online install planted both root
/// symlinks, offline install planted only `foo`.
///
/// **Invariant invariant — `(name, realpath)` dedupe + fail-closed
/// on ghost members.** Pre-the invariant this BFS dedupe-keyed by canonical
/// source path alone. That regressed the the invariant alias contract: if
/// the consumer aliases a workspace member through `file:` (root has
/// `"aliasfoo": "file:./packages/foo"`) AND a different member has
/// a transitive `workspace:` ref to the canonical name (bar's pkg.json
/// declares `"foo": "workspace:*"`), the seed set already contained
/// foo's realpath under the alias name, so the BFS skipped queueing
/// the canonical `node_modules/foo` link. `require('foo')` from
/// inside bar then failed at runtime. Invariant keys visited by
/// `(name, canonical realpath)` matching `pre_extract_file_link_workspace_members`'s
/// dedupe (install.rs ~628) so distinct local names for the same
/// member realpath each get their own root symlink.
///
/// Pre-the invariant the BFS also silently skipped transitive `workspace:`
/// refs that didn't match any member. That's inconsistent with both
/// `extract_workspace_protocol_deps` (root, errors) and
/// `recurse_local_source_deps`'s the invariant reject (transitive
/// file:/link: walker, errors). Invariant errors with the same shape
/// as the the invariant reject — available-member list + source manifest
/// path — so misconfigured workspace graphs fail at install time
/// rather than break at runtime.
pub(super) fn expand_workspace_member_deps_with_transitives(
    workspace_member_deps: &mut Vec<WorkspaceMemberLink>,
    all_workspace_members: &[WorkspaceMemberLink],
) -> Result<(), LpmError> {
    if all_workspace_members.is_empty() || workspace_member_deps.is_empty() {
        return Ok(());
    }
    let canonicalize_path = crate::workspace_discovery_cache::canonicalize_or_original;
    let members_by_name: HashMap<&str, &WorkspaceMemberLink> = all_workspace_members
        .iter()
        .map(|member| (member.name.as_str(), member))
        .collect();
    // Visited key: `(local_name, canonical realpath)`. Distinct local
    // names sharing one source dir (alias case — e.g.,
    // `"aliasfoo": "file:./packages/foo"` plus `"foo": "workspace:*"`)
    // each carry their own entry so `link_workspace_members` plants
    // both `node_modules/aliasfoo` and `node_modules/foo`. Same as
    // the dedupe shape in `pre_extract_file_link_workspace_members`.
    let mut link_indexes: HashMap<(String, PathBuf), usize> = workspace_member_deps
        .iter()
        .enumerate()
        .map(|(index, member)| {
            (
                (
                    member.link_name.clone(),
                    canonicalize_path(member.resolution_dir()),
                ),
                index,
            )
        })
        .collect();
    let mut queue: std::collections::VecDeque<WorkspaceMemberLink> =
        workspace_member_deps.iter().cloned().collect();
    while let Some(member) = queue.pop_front() {
        let pkg_json_path = member.resolution_dir().join("package.json");
        let content = match lpm_common::read_text_file_capped(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => continue,
            Err(error) => return Err(error.into()),
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) else {
            continue;
        };
        let optional_names: HashSet<&str> = value
            .get("optionalDependencies")
            .and_then(|dependencies| dependencies.as_object())
            .into_iter()
            .flat_map(|dependencies| dependencies.keys().map(String::as_str))
            .collect();
        let optional_peer_names: HashSet<&str> = value
            .get("peerDependenciesMeta")
            .and_then(|meta| meta.as_object())
            .into_iter()
            .flatten()
            .filter(|(_, meta)| {
                meta.get("optional")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            })
            .map(|(name, _)| name.as_str())
            .collect();
        for field in ["dependencies", "peerDependencies", "optionalDependencies"] {
            let Some(deps_obj) = value.get(field).and_then(|v| v.as_object()) else {
                continue;
            };
            let peers = field == "peerDependencies";
            for (local_name, raw) in deps_obj {
                let Some(raw_s) = raw.as_str() else {
                    continue;
                };
                if !raw_s.starts_with("workspace:") {
                    continue;
                }
                let target_member = members_by_name.get(local_name.as_str()).copied();
                // A peer no member satisfies is an unmet peer, which the
                // declaring member's own install reports.
                if peers
                    && target_member.is_none_or(|member| {
                        lpm_workspace::validate_workspace_protocol_version(
                            local_name,
                            raw_s,
                            &member.version,
                        )
                        .is_err()
                    })
                {
                    continue;
                }
                let Some(target_member) = target_member else {
                    // **Invariant invariant — fail closed.** Mirror
                    // the the invariant reject in `recurse_local_source_deps`
                    // (file:/link: walker) so unresolved transitive
                    // `workspace:` refs surface a typed error at the
                    // manifest-read boundary instead of producing a
                    // silent success with missing root symlinks.
                    let mut available: Vec<&str> = all_workspace_members
                        .iter()
                        .map(|m| m.name.as_str())
                        .collect();
                    available.sort();
                    let available_str = if available.is_empty() {
                        "(this project is not a workspace)".to_string()
                    } else {
                        available.join(", ")
                    };
                    return Err(LpmError::Workspace(format!(
                        "transitive `workspace:` dep `{}` (\"{}\") declared in {} \
                         references package `{}` which is not a workspace member. \
                         Available members: {}. Workspace transitives only resolve \
                         when the named package is a workspace member.",
                        local_name,
                        raw_s,
                        pkg_json_path.display(),
                        local_name,
                        available_str,
                    )));
                };
                lpm_workspace::validate_workspace_protocol_version(
                    local_name,
                    raw_s,
                    &target_member.version,
                )
                .map_err(LpmError::Workspace)?;
                let canonical = canonicalize_path(target_member.resolution_dir());
                let key = (local_name.clone(), canonical);
                let optional = member.optional
                    || optional_names.contains(local_name.as_str())
                    || (peers && optional_peer_names.contains(local_name.as_str()));
                if let Some(&index) = link_indexes.get(&key) {
                    if workspace_member_deps[index].optional && !optional {
                        workspace_member_deps[index].optional = false;
                        queue.push_back(workspace_member_deps[index].clone());
                    }
                    continue;
                }
                let entry = WorkspaceMemberLink {
                    name: target_member.name.clone(),
                    link_name: local_name.clone(),
                    version: target_member.version.clone(),
                    package_dir: target_member.package_dir.clone(),
                    source_dir: target_member.source_dir.clone(),
                    optional,
                };
                link_indexes.insert(key, workspace_member_deps.len());
                workspace_member_deps.push(entry.clone());
                queue.push_back(entry);
            }
        }
    }
    Ok(())
}

/// Leave out the optional members whose `engines.node` the policy rejects.
/// In the virtual store the resolved graph checks the members it installs;
/// the plain links it doesn't install need this.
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
}

impl RecursiveTarget {
    pub(super) fn new(install_records_withheld: Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            install_records_withheld,
        }
    }
}

/// The workspace members this command installed, and the ones its installs
/// linked from a package in their graphs (a member a registry package
/// depends on or peers on), each of which needs its own install.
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
/// outermost one finishes.
pub(super) struct MemberInstallScope(());

impl MemberInstallScope {
    pub(super) fn enter() -> Self {
        member_installs().depth += 1;
        Self(())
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
    member_installs()
        .installed
        .insert(crate::workspace_discovery_cache::canonicalize_or_original(
            project_dir,
        ));
}

/// Record that an install linked the workspace members at `dirs`
/// (canonical) from packages in its graph.
pub(super) fn note_graph_linked_members(dirs: impl IntoIterator<Item = PathBuf>) {
    let mut installs = member_installs();
    for dir in dirs {
        if !installs.installed.contains(&dir) {
            installs.reached.insert(dir);
        }
    }
}

/// The workspace members installs linked from their graphs that this
/// command hasn't installed, which it no longer tracks as reached.
pub(super) fn take_members_needing_install() -> Vec<PathBuf> {
    let mut installs = member_installs();
    let reached = std::mem::take(&mut installs.reached);
    reached
        .into_iter()
        .filter(|dir| !installs.installed.contains(dir))
        .collect()
}

/// The names of the members of `workspace` whose folders, package or
/// publish, are among `dirs` (canonical).
pub(super) fn member_names_for_dirs(
    workspace: &lpm_workspace::Workspace,
    dirs: &[PathBuf],
) -> Result<Vec<String>, LpmError> {
    let dirs: HashSet<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
    let mut names: Vec<String> = all_workspace_members(Some(workspace))?
        .into_iter()
        .filter(|member| {
            dirs.contains(canonicalize(&member.package_dir).as_path())
                || dirs.contains(canonicalize(&member.source_dir).as_path())
        })
        .map(|member| member.name)
        .collect();
    names.sort_unstable();
    names.dedup();
    Ok(names)
}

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
pub(super) fn in_recursive_install() -> bool {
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
    for member in members {
        if peer_named(&member.link_name)
            || own_peers.store_names.contains(&member.link_name)
            || own_peers.declared.hold_against(member)
        {
            continue;
        }
        link_member(&node_modules, member)?;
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
        links.linked += 1;
    }
    Ok(links)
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
