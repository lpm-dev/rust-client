use super::*;

/// Try to use the lockfile as a fast path.
///
/// Returns `Some(LockfileFastPath)` if the lockfile exists and every declared
/// dependency in package.json has a matching entry in it. Otherwise returns
/// `None` to signal that fresh resolution is needed.
///
/// The parsed `Lockfile` is returned alongside the install packages so the
/// install driver can patch `LockedPackage.tarball` and re-emit the lockfile
/// on the writeback path without re-parsing.
pub(super) struct LockfileFastPath {
    pub(super) packages: Vec<InstallPackage>,
    /// Shared parsed lockfile. The writeback path clones it lazily only when
    /// fields actually need to change.
    pub(super) lockfile: Arc<lpm_lockfile::Lockfile>,
    /// An `lpm.lockb` from an earlier LPM CLI sits beside the lockfile, and
    /// the install removes it.
    pub(super) obsolete_binary_lockfile: bool,
    /// Canonical paths and `(len, modified)` stamps for local `.tgz` archives
    /// already integrity-verified during lockfile replay validation.
    pub(super) verified_local_archives: HashMap<PathBuf, (u64, std::time::SystemTime)>,
    /// Local folders the lockfile records as copies, written by an LPM CLI
    /// that installed them from the store, which this install links to
    /// their folders instead (see [`leave_linked_members_bare`]).
    pub(super) linked_member_copies: LinkedFolderCopies,
    /// The dependency specs of the local folders the replay read, by
    /// canonical folder.
    pub(super) local_source_specs: HashMap<PathBuf, Vec<SourceDep>>,
    /// Keys (`name\0version\0source`) of unfiltered remote tarball rows whose
    /// recorded dependencies/peers were empty AND whose archive was not yet
    /// present in the local store during replay (so post-fetch validation is
    /// required before linking).
    pub(super) unverified_empty_deps_remote_tarballs: HashSet<String>,
}

/// The workspace members an install copies rather than links (see
/// [`super::workspace::MemberCopies`]), which its lockfile records as rows
/// for their folders with full manifest fingerprints.
#[derive(Default)]
pub(super) struct ExpectedMemberCopies {
    /// The folders of every member the install copies.
    pub(super) folders: Arc<super::workspace::CopiedMemberFolders>,
    /// The canonical folder of each copied member the project depends on or
    /// peers on, with its name.
    pub(super) direct: Vec<(PathBuf, String)>,
}

impl ExpectedMemberCopies {
    /// The copies `folders` of an install whose project depends on, or peers
    /// on, the copied `members`.
    pub(super) fn new(
        members: &[WorkspaceMemberLink],
        folders: Arc<super::workspace::CopiedMemberFolders>,
    ) -> Self {
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let mut direct: Vec<(PathBuf, String)> = members
            .iter()
            .map(|member| (canonicalize(member.resolution_dir()), member.name.clone()))
            .collect();
        direct.sort_unstable();
        direct.dedup();
        Self { folders, direct }
    }

    /// How `rows`, a lockfile's rows relative to `lockfile_dir`, record the
    /// copied members (see [`CopyRecordIssues`]).
    pub(super) fn check(
        &self,
        rows: &[&lpm_lockfile::LockedPackage],
        lockfile_dir: &Path,
    ) -> CopyRecordIssues {
        let mut issues = CopyRecordIssues::default();
        if self.folders.is_empty() {
            return issues;
        }
        let mut recorded = HashSet::with_capacity(self.direct.len());
        for row in rows {
            let Some(Ok(lpm_lockfile::Source::Directory { path })) = row.source_kind() else {
                continue;
            };
            let Ok(folder) = lockfile_dir.join(&path).canonicalize() else {
                continue;
            };
            if !self.folders.all.contains(&folder) {
                continue;
            }
            let fingerprint = row.manifest_fingerprint.as_deref();
            let identity = read_local_manifest_identity(&folder, Some(&row.name))
                .ok()
                .flatten();
            // A link is recorded by the identity alone, which reads whatever
            // the member's dependencies are.
            if identity
                .as_ref()
                .is_some_and(|identity| fingerprint == Some(identity.linked_fingerprint().as_str()))
            {
                issues.as_links.push(row.name.clone());
                continue;
            }
            if identity
                .and_then(|identity| identity.semantics(&folder).ok())
                .is_some_and(|semantics| fingerprint != Some(semantics.fingerprint.as_str()))
            {
                issues.drifted.push(row.name.clone());
            }
            recorded.insert(folder);
        }
        issues.as_links.extend(
            self.direct
                .iter()
                .filter(|(folder, _)| !recorded.contains(folder))
                .map(|(_, name)| name.clone()),
        );
        for names in [&mut issues.as_links, &mut issues.drifted] {
            names.sort_unstable();
            names.dedup();
        }
        issues
    }

    /// [`Self::check`] of the lockfile at `lockfile_path`.
    fn check_at(&self, lockfile_path: &Path) -> CopyRecordIssues {
        if self.folders.is_empty() || !workspace_lockfile::exists(lockfile_path) {
            return CopyRecordIssues::default();
        }
        let Some(lockfile_dir) = lockfile_path.parent() else {
            return CopyRecordIssues::default();
        };
        workspace_lockfile::with_package_rows(lockfile_path, |_, rows| {
            self.check(rows, lockfile_dir)
        })
        .unwrap_or_default()
    }
}

/// How a lockfile fails to record the copies an install makes of
/// workspace members.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct CopyRecordIssues {
    /// Copied members it records as links (a row with the manifest
    /// fingerprint of a linked member), or doesn't record at all.
    pub(super) as_links: Vec<String>,
    /// Copied members it records copies of made from a manifest that has
    /// changed since.
    pub(super) drifted: Vec<String>,
}

impl CopyRecordIssues {
    pub(super) fn is_empty(&self) -> bool {
        self.as_links.is_empty() && self.drifted.is_empty()
    }

    /// What lpm.lock records wrongly, in words.
    fn describe(&self) -> String {
        let mut parts = Vec::with_capacity(2);
        if !self.as_links.is_empty() {
            let one = self.as_links.len() == 1;
            parts.push(format!(
                "lpm.lock records workspace {} as {}, but this install copies {} (injected)",
                member_list(&self.as_links),
                if one { "a link" } else { "links" },
                if one { "it" } else { "them" },
            ));
        }
        if !self.drifted.is_empty() {
            parts.push(format!(
                "lpm.lock records a copy of workspace {} made from an older package.json",
                member_list(&self.drifted),
            ));
        }
        parts.join("; ")
    }

    /// Whether the lockfile records the copied workspace member `name` as a
    /// link.
    fn links(&self, name: &str) -> bool {
        self.as_links.iter().any(|member| member == name)
    }

    /// The info line an online install prints before it resolves again.
    fn resolving_again(&self) -> &'static str {
        if self.as_links.is_empty() {
            "Lockfile records copies of injected workspace members made from older manifests; resolving again."
        } else {
            "Lockfile records injected workspace members as links; resolving again to copy them."
        }
    }

    fn frozen_error(&self) -> LpmError {
        LpmError::Lockfile(format!(
            "Frozen lockfile mismatch\n  lockfile    lpm.lock\n  hint        {}; run `lpm install` locally and commit lpm.lock",
            self.describe()
        ))
    }

    fn offline_error(&self) -> LpmError {
        LpmError::Lockfile(format!(
            "{}: {}. Run `lpm install` online to record the current copies{}.",
            offline_subject(),
            self.describe(),
            then_retry_offline(),
        ))
    }
}

fn member_list(members: &[String]) -> String {
    format!(
        "{} {}",
        if members.len() == 1 {
            "member"
        } else {
            "members"
        },
        members.join(", ")
    )
}

/// How an offline replay's errors name what ran: `--offline`, which the
/// user typed, or the refresh of injected copies a listed script started.
fn offline_subject() -> &'static str {
    if super::replay::refresh_replay().is_some() {
        "the refresh"
    } else {
        "--offline"
    }
}

/// What an offline replay's errors ask the user to do once they have
/// reconciled the lockfile: retry `--offline`, unless the user never typed it.
fn then_retry_offline() -> &'static str {
    if super::replay::refresh_replay().is_some() {
        ""
    } else {
        ", then retry --offline"
    }
}

pub(super) const MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE: u32 = 2;

pub(super) fn lockfile_needs_dependency_engine_repair(lockfile: &lpm_lockfile::Lockfile) -> bool {
    lockfile.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES
}

pub(super) fn lockfile_needs_peer_state_repair(
    lockfile: &lpm_lockfile::Lockfile,
    auto_install_peers: bool,
) -> bool {
    (auto_install_peers
        && lockfile.metadata.lockfile_version < MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE)
        || (lockfile.metadata.lockfile_version
            < lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
            && lockfile
                .packages
                .iter()
                .chain(lockfile.workspace_packages.values())
                .any(|package| !package.peers.is_empty()))
}

pub(super) fn lockfile_needs_scoped_peer_refresh_with_rows<'a>(
    lockfile: &lpm_lockfile::Lockfile,
    packages: impl IntoIterator<Item = &'a lpm_lockfile::LockedPackage>,
) -> bool {
    !lockfile.metadata.scoped_peers
        && lockfile.metadata.resolved_with.as_deref()
            != Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        && lockfile.has_peer_or_local_directory_state_with_rows(packages)
}

pub(super) fn lockfile_needs_scoped_peer_refresh_with_install_packages(
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[InstallPackage],
) -> bool {
    !lockfile.metadata.scoped_peers
        && lockfile.metadata.resolved_with.as_deref()
            != Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        && (lockfile.has_peer_or_local_directory_state()
            || packages.iter().any(|pkg| {
                !pkg.peers.is_empty()
                    || !pkg.peer_targets.is_empty()
                    || pkg.source.starts_with("directory+")
            }))
}

pub(super) fn lockfile_needs_scoped_peer_refresh(lockfile: &lpm_lockfile::Lockfile) -> bool {
    lockfile_needs_scoped_peer_refresh_with_rows(
        lockfile,
        lockfile
            .packages
            .iter()
            .chain(lockfile.workspace_packages.values()),
    )
}

pub(super) fn importer_snapshot_is_authoritative(
    snapshot: &lpm_lockfile::ImporterSnapshot,
) -> bool {
    snapshot.auto_install_peers.is_some()
}

pub(super) struct LockfileSelectionInput<'a> {
    pub(super) lockfile_path: &'a Path,
    pub(super) deps: &'a HashMap<String, String>,
    pub(super) optional_root_names: &'a HashSet<String>,
    pub(super) catalog_resolutions: CatalogResolutions<'a>,
    pub(super) workspace: Option<&'a lpm_workspace::Workspace>,
    pub(super) client: &'a RegistryClient,
    pub(super) route_table: &'a RouteTable,
    pub(super) gate_stats: &'a GateStats,
    pub(super) frozen_lockfile_active: bool,
    pub(super) force: bool,
    pub(super) overrides_changed: bool,
    pub(super) workspace_root_provider_state_changed: bool,
    pub(super) importer_snapshot_changed: bool,
    /// Sources of the workspace members the project requires (see
    /// [`member_required_but_locked_optional`]).
    pub(super) required_member_sources: &'a HashSet<String>,
    /// See [`TryLockfileFastPathInput::linked_member_dirs`].
    pub(super) linked_member_dirs: LinkedMemberDirs<'a>,
    /// See [`TryLockfileFastPathInput::member_copies`].
    pub(super) member_copies: &'a ExpectedMemberCopies,
    /// The workspace members a copied folder may reach, under the virtual
    /// store, which links them from the copy's own entry (see
    /// [`copies_missing_member_edges`]).
    pub(super) members_copies_reach: Option<&'a [WorkspaceMemberLink]>,
    pub(super) is_add_invocation: bool,
    pub(super) overrides: Option<&'a lpm_resolver::OverrideSet>,
    pub(super) auto_install_peers: bool,
    pub(super) allow_cold_empty_tarball_replay: bool,
    pub(super) lpm_root: &'a lpm_common::LpmRoot,
    pub(super) store_version: lpm_store::StoreVersion,
    pub(super) block_exotic_subdeps: bool,
    pub(super) before_cutoff_nanos: Option<i128>,
    pub(super) workspace_members: &'a [WorkspaceMemberLink],
    pub(super) json_output: bool,
}

fn workspace_member_source_map<'a>(
    project_dir: &Path,
    members: &'a [WorkspaceMemberLink],
) -> HashMap<String, &'a WorkspaceMemberLink> {
    let mut sources = HashMap::with_capacity(members.len() * 2);
    for member in members {
        let dir_source = workspace_member_source(project_dir, member.resolution_dir());
        if let Some(rel) = dir_source.strip_prefix("directory+") {
            sources.insert(format!("link+{rel}"), member);
        }
        sources.insert(dir_source, member);
    }
    sources
}

fn classify_lockfile_exotic_kind(source: &str) -> Result<Option<&'static str>, ()> {
    if source == "npm" || source == "lpm" {
        return Ok(None);
    }
    if let Some(rest) = source.strip_prefix("registry+") {
        return if rest.is_empty() { Err(()) } else { Ok(None) };
    }
    if let Some(rest) = source.strip_prefix("git+") {
        return if rest.is_empty() {
            Err(())
        } else {
            Ok(Some("git"))
        };
    }
    if let Some(rest) = source.strip_prefix("tarball+") {
        return if rest.is_empty() {
            Err(())
        } else {
            Ok(Some("tarball"))
        };
    }
    if let Some(rest) = source.strip_prefix("directory+") {
        return if rest.is_empty() {
            Err(())
        } else {
            Ok(Some("file:"))
        };
    }
    if let Some(rest) = source.strip_prefix("link+") {
        return if rest.is_empty() {
            Err(())
        } else {
            Ok(Some("link:"))
        };
    }
    Err(())
}

#[inline]
fn is_local_dir_or_link_source(source: &str) -> bool {
    source
        .strip_prefix("directory+")
        .is_some_and(|rest| !rest.is_empty())
        || source
            .strip_prefix("link+")
            .is_some_and(|rest| !rest.is_empty())
}

fn read_member_raw_dependency_specs(member_dir: &Path) -> Option<Vec<(String, String)>> {
    let manifest_path = member_dir.join("package.json");
    let content =
        lpm_common::read_text_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let stripped = lpm_common::strip_utf8_bom_str(&content);
    let package: lpm_workspace::PackageJson = serde_json::from_str(stripped).ok()?;
    let mut specs = Vec::with_capacity(
        package.dependencies.len()
            + package.dev_dependencies.len()
            + package.optional_dependencies.len()
            + package.peer_dependencies.len(),
    );
    for (name, raw) in package
        .dependencies
        .into_iter()
        .chain(package.dev_dependencies)
        .chain(package.optional_dependencies)
        .chain(package.peer_dependencies)
    {
        specs.push((name, raw));
    }
    Some(specs)
}

fn member_manifest_declares_matching_exotic_source<'a>(
    member: &'a WorkspaceMemberLink,
    project_dir: &Path,
    local_name: &str,
    locked_source: &lpm_lockfile::Source,
    cache: &mut HashMap<&'a Path, Option<Vec<(String, String)>>>,
) -> bool {
    let member_dir = member.resolution_dir();
    let specs = match cache.entry(member_dir) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(read_member_raw_dependency_specs(member_dir))
        }
    };
    let Some(specs) = specs.as_deref() else {
        return false;
    };
    specs.iter().any(|(spec_name, raw_spec)| {
        if spec_name != local_name {
            return false;
        }
        let Ok(requested) = lpm_resolver::Specifier::parse(raw_spec) else {
            return false;
        };
        match (locked_source, requested) {
            (
                lpm_lockfile::Source::Git { url: locked_url },
                lpm_resolver::Specifier::Git { url, refspec },
            ) => locked_github_source_matches_request(locked_url, &url, refspec.as_deref()),
            (
                lpm_lockfile::Source::Tarball { url: locked_url },
                lpm_resolver::Specifier::Tarball { url, .. },
            ) => locked_url == &url,
            (
                lpm_lockfile::Source::Tarball { url: locked_url },
                lpm_resolver::Specifier::File { path },
            ) => locked_url.strip_prefix("file:").is_some_and(|locked| {
                matches!(
                    (
                        member_dir.join(&path).canonicalize(),
                        project_dir.join(locked).canonicalize(),
                    ),
                    (Ok(declared), Ok(resolved)) if declared == resolved
                )
            }),
            _ => false,
        }
    })
}

pub(super) fn packages_have_non_direct_exotic_candidate(
    packages: &[InstallPackage],
) -> Result<bool, LpmError> {
    let mut has_candidate = false;
    for pkg in packages {
        if pkg.is_direct {
            continue;
        }
        match classify_lockfile_exotic_kind(&pkg.source) {
            Ok(None) => {}
            Ok(Some(_)) => has_candidate = true,
            Err(()) => {
                let shown = lpm_resolver::source_without_url_secrets(&pkg.source);
                return Err(LpmError::Resolution(Box::new(
                    lpm_common::ResolutionErrorContext {
                        package: pkg.name.clone(),
                        requested: shown.into_owned(),
                        dependency: pkg.name.clone(),
                        required_by: None,
                        kind: lpm_common::ResolutionFailureKind::PolicyBlocked,
                        reason: "unrecognized non-registry subdependency source in lockfile \
                                 blocked by block-exotic-subdeps"
                            .to_string(),
                        available_versions: None,
                        newest_version: None,
                        derivation: None,
                    },
                )));
            }
        }
    }
    Ok(has_candidate)
}

pub(super) fn enforce_before_cutoff_on_install_packages(
    packages: &[InstallPackage],
    before_cutoff_nanos: Option<i128>,
) -> Result<(), LpmError> {
    let Some(cutoff) = before_cutoff_nanos else {
        return Ok(());
    };
    for pkg in packages {
        if !pkg.source.starts_with("registry+") {
            continue;
        }
        match pkg.registry_published_at.as_deref() {
            None => {
                let cutoff_rfc3339 = lpm_resolver::format_before_cutoff_nanos_rfc3339(cutoff);
                return Err(LpmError::Lockfile(format!(
                    "Lockfile does not record a publish timestamp for {}@{}, required by --before {cutoff_rfc3339}\n  \
                     lockfile    lpm.lock\n  \
                     hint        run `lpm install --before {cutoff_rfc3339}` online to refresh lpm.lock with publish timestamps",
                    pkg.name, pkg.version,
                )));
            }
            Some(raw) => match lpm_resolver::parse_npm_time_nanos(raw) {
                None => {
                    let cutoff_rfc3339 = lpm_resolver::format_before_cutoff_nanos_rfc3339(cutoff);
                    return Err(LpmError::Lockfile(format!(
                        "Lockfile records an invalid publish timestamp `{raw}` for {}@{}, required by --before {cutoff_rfc3339}\n  \
                         lockfile    lpm.lock\n  \
                         hint        run `lpm install --before {cutoff_rfc3339}` online to refresh lpm.lock",
                        pkg.name, pkg.version,
                    )));
                }
                Some(published_nanos) if published_nanos > cutoff => {
                    let cutoff_rfc3339 = lpm_resolver::format_before_cutoff_nanos_rfc3339(cutoff);
                    return Err(LpmError::Lockfile(format!(
                        "Locked package {}@{} was published at {}, which is after --before {cutoff_rfc3339}\n  \
                         lockfile    lpm.lock\n  \
                         hint        run `lpm install --before {cutoff_rfc3339}` online to resolve versions published at or before {cutoff_rfc3339}",
                        pkg.name,
                        pkg.version,
                        lpm_resolver::format_before_cutoff_nanos_rfc3339(published_nanos),
                    )));
                }
                Some(_) => {}
            },
        }
    }
    Ok(())
}

pub(super) fn locked_packages_violate_before_cutoff(
    packages: &[InstallPackage],
    before_cutoff_nanos: Option<i128>,
) -> bool {
    let Some(cutoff) = before_cutoff_nanos else {
        return false;
    };
    packages.iter().any(|pkg| {
        if !pkg.source.starts_with("registry+") {
            return false;
        }
        !pkg.registry_published_at
            .as_deref()
            .and_then(lpm_resolver::parse_npm_time_nanos)
            .is_some_and(|published_nanos| published_nanos <= cutoff)
    })
}

pub(super) fn enforce_block_exotic_subdeps_on_install_packages(
    packages: &[InstallPackage],
    project_dir: &Path,
    workspace_members: &[WorkspaceMemberLink],
    block_exotic_subdeps: bool,
) -> Result<(), LpmError> {
    if !block_exotic_subdeps || !packages_have_non_direct_exotic_candidate(packages)? {
        return Ok(());
    }
    enforce_block_exotic_subdeps_after_prescan(packages, project_dir, workspace_members)
}

pub(super) fn enforce_block_exotic_subdeps_after_prescan(
    packages: &[InstallPackage],
    project_dir: &Path,
    workspace_members: &[WorkspaceMemberLink],
) -> Result<(), LpmError> {
    let workspace_member_by_source = workspace_member_source_map(project_dir, workspace_members);
    let mut candidates: Vec<(usize, &'static str)> = Vec::new();
    for (idx, pkg) in packages.iter().enumerate() {
        if pkg.is_direct || workspace_member_by_source.contains_key(&pkg.source) {
            continue;
        }
        if let Ok(Some(kind)) = classify_lockfile_exotic_kind(&pkg.source) {
            candidates.push((idx, kind));
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }

    let mut candidate_slot: Vec<Option<usize>> = vec![None; packages.len()];
    for (slot, &(pkg_idx, _)) in candidates.iter().enumerate() {
        candidate_slot[pkg_idx] = Some(slot);
    }

    let traversal = PackageTraversalIndex::new(packages);
    let mut candidate_parents: Vec<Vec<(usize, &str, bool)>> = vec![Vec::new(); candidates.len()];
    for (parent_idx, parent) in packages.iter().enumerate() {
        for (local_name, target_id) in &parent.dependency_targets {
            if let Some(&child_idx) = traversal.by_instance.get(target_id)
                && let Some(slot) = candidate_slot[child_idx]
            {
                candidate_parents[slot].push((parent_idx, local_name.as_str(), false));
            }
        }
        for (local_name, version) in &parent.dependencies {
            if parent.dependency_targets.contains_key(local_name) {
                continue;
            }
            if let Some(child_idx) = traversal.dependency(parent, local_name, version)
                && let Some(slot) = candidate_slot[child_idx]
            {
                candidate_parents[slot].push((parent_idx, local_name.as_str(), false));
            }
        }
        for (local_name, target_id) in &parent.peer_targets {
            if let Some(&child_idx) = traversal.by_instance.get(target_id)
                && let Some(slot) = candidate_slot[child_idx]
            {
                candidate_parents[slot].push((parent_idx, local_name.as_str(), true));
            }
        }
        for peer in &parent.peers {
            if parent.peer_targets.contains_key(&peer.local_name) {
                continue;
            }
            if let Some(child_idx) = traversal.peer(parent, peer)
                && let Some(slot) = candidate_slot[child_idx]
            {
                candidate_parents[slot].push((parent_idx, peer.local_name.as_str(), true));
            }
        }
    }

    // Walk forward from direct and workspace-member rows through local Directory/Link edges
    // so detached local-folder cycles cannot vouch for themselves.
    let mut reachable_local = vec![false; packages.len()];
    let mut queue = std::collections::VecDeque::new();
    for (idx, pkg) in packages.iter().enumerate() {
        if is_local_dir_or_link_source(&pkg.source)
            && (pkg.is_direct || workspace_member_by_source.contains_key(&pkg.source))
        {
            reachable_local[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(curr) = queue.pop_front() {
        let parent = &packages[curr];
        let mut visit_child = |child_idx: usize| {
            if !reachable_local[child_idx]
                && is_local_dir_or_link_source(&packages[child_idx].source)
            {
                reachable_local[child_idx] = true;
                queue.push_back(child_idx);
            }
        };
        for target_id in parent.dependency_targets.values() {
            if let Some(&child_idx) = traversal.by_instance.get(target_id) {
                visit_child(child_idx);
            }
        }
        for (local_name, version) in &parent.dependencies {
            if !parent.dependency_targets.contains_key(local_name)
                && let Some(child_idx) = traversal.dependency(parent, local_name, version)
            {
                visit_child(child_idx);
            }
        }
        for target_id in parent.peer_targets.values() {
            if let Some(&child_idx) = traversal.by_instance.get(target_id) {
                visit_child(child_idx);
            }
        }
        for peer in &parent.peers {
            if !parent.peer_targets.contains_key(&peer.local_name)
                && let Some(child_idx) = traversal.peer(parent, peer)
            {
                visit_child(child_idx);
            }
        }
    }

    let mut member_specs_cache: HashMap<&Path, Option<Vec<(String, String)>>> = HashMap::new();
    let mut authorized_local_overrides: Option<AuthorizedLocalOverrides> = None;

    for (slot, &(idx, kind)) in candidates.iter().enumerate() {
        let pkg = &packages[idx];
        let parent_list = &candidate_parents[slot];
        let allowed = match kind {
            "git" | "tarball" => {
                if let Ok(parsed_source) = lpm_lockfile::Source::parse(&pkg.source)
                    && !parent_list.is_empty()
                {
                    let mut has_declaring_member = false;
                    let mut all_parents_local_or_member = true;
                    for &(parent_idx, local_name, _) in parent_list {
                        if let Some(member) =
                            workspace_member_by_source.get(&packages[parent_idx].source)
                            && member_manifest_declares_matching_exotic_source(
                                member,
                                project_dir,
                                local_name,
                                &parsed_source,
                                &mut member_specs_cache,
                            )
                        {
                            has_declaring_member = true;
                        } else if !reachable_local[parent_idx] {
                            all_parents_local_or_member = false;
                            break;
                        }
                    }
                    has_declaring_member && all_parents_local_or_member
                } else {
                    false
                }
            }
            "file:" | "link:" => {
                if parent_list.is_empty() {
                    false
                } else {
                    let authorized = authorized_local_overrides.get_or_insert_with(|| {
                        collect_authorized_local_overrides(project_dir, None)
                    });
                    let mut has_dep_edge = false;
                    let mut all_deps_authorized = true;
                    for &(parent_idx, local_name, is_peer) in parent_list {
                        if is_peer {
                            continue;
                        }
                        has_dep_edge = true;
                        if !reachable_local[parent_idx]
                            && !is_authorized_local_override_edge(
                                pkg,
                                &packages[parent_idx],
                                local_name,
                                false,
                                project_dir,
                                authorized,
                            )
                        {
                            all_deps_authorized = false;
                            break;
                        }
                    }
                    if !all_deps_authorized {
                        false
                    } else if has_dep_edge {
                        // A matching dependency edge already authorizes this exact
                        // package instance, so peer edges bound to it are authorized too.
                        true
                    } else {
                        parent_list
                            .iter()
                            .all(|&(parent_idx, local_name, is_peer)| {
                                reachable_local[parent_idx]
                                    || is_authorized_local_override_edge(
                                        pkg,
                                        &packages[parent_idx],
                                        local_name,
                                        is_peer,
                                        project_dir,
                                        authorized,
                                    )
                            })
                    }
                }
            }
            _ => false,
        };
        if !allowed {
            let offending_parent = parent_list
                .iter()
                .copied()
                .find(|&(parent_idx, _, _)| !reachable_local[parent_idx])
                .or_else(|| parent_list.first().copied())
                .map(|(p, _, _)| format!("{}@{}", packages[p].name, packages[p].version));
            let shown = lpm_resolver::source_without_url_secrets(&pkg.source);
            return Err(LpmError::Resolution(Box::new(
                lpm_common::ResolutionErrorContext {
                    package: pkg.name.clone(),
                    requested: shown.into_owned(),
                    dependency: pkg.name.clone(),
                    required_by: offending_parent,
                    kind: lpm_common::ResolutionFailureKind::PolicyBlocked,
                    reason: format!(
                        "exotic {kind} subdependency in lockfile blocked by block-exotic-subdeps; \
                         declare it directly at the project root, override it via lpm.overrides, \
                         or disable via `lpm config exotic-subdeps`"
                    ),
                    available_versions: None,
                    newest_version: None,
                    derivation: None,
                },
            )));
        }
    }
    Ok(())
}

pub(super) fn select_lockfile_install_plan_deferring_frozen_before(
    input: LockfileSelectionInput<'_>,
) -> Result<Option<LockfileFastPath>, LpmError> {
    let enforce_before_cutoff = !input.frozen_lockfile_active;
    select_lockfile_install_plan_inner(input, enforce_before_cutoff)
}

pub(super) async fn hydrate_and_enforce_before_cutoff(
    packages: &mut [InstallPackage],
    client: &RegistryClient,
    route_table: &lpm_registry::RouteTable,
    before_cutoff_nanos: Option<i128>,
) -> Result<(), LpmError> {
    if before_cutoff_nanos.is_none() {
        return Ok(());
    }
    hydrate_missing_publish_times_in_memory(packages, client, route_table).await?;
    enforce_before_cutoff_on_install_packages(packages, before_cutoff_nanos)
}

fn normalized_registry_base_url(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let origin = parsed.origin().ascii_serialization();
    let path = parsed.path().trim_end_matches('/');
    Some(format!("{origin}{path}"))
}

fn is_public_npm_root_origin(url: &str) -> bool {
    crate::npm_public_source::is_public_npm_origin(url)
        && reqwest::Url::parse(url.trim())
            .ok()
            .is_some_and(|parsed| parsed.path().trim_end_matches('/').is_empty())
}

fn npm_origin_matches_route(
    origin: &str,
    route: &lpm_registry::UpstreamRoute,
    client: &RegistryClient,
) -> Option<String> {
    let origin_key = normalized_registry_base_url(origin)?;
    let matches = match route {
        lpm_registry::UpstreamRoute::NpmDirect => {
            normalized_registry_base_url(client.npm_registry_url())
                .is_some_and(|configured| configured == origin_key)
                || (is_public_npm_root_origin(client.npm_registry_url())
                    && is_public_npm_root_origin(origin))
        }
        lpm_registry::UpstreamRoute::LpmWorker => {
            is_public_npm_root_origin(origin)
                || crate::npm_public_source::is_lpm_registry_origin(origin, client)
        }
        lpm_registry::UpstreamRoute::Custom { target, .. } => {
            normalized_registry_base_url(&target.base_url)
                .is_some_and(|configured| configured == origin_key)
        }
    };
    matches.then_some(origin_key)
}

async fn hydrate_missing_publish_times_in_memory(
    packages: &mut [InstallPackage],
    client: &RegistryClient,
    route_table: &lpm_registry::RouteTable,
) -> Result<(), LpmError> {
    use futures::{StreamExt as _, TryStreamExt as _};

    let mut missing_npm: std::collections::BTreeMap<String, Option<String>> =
        std::collections::BTreeMap::new();
    let mut authorized_npm_origins: HashMap<String, Vec<String>> = HashMap::new();
    let mut missing_lpm: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for pkg in packages.iter() {
        if pkg.registry_published_at.is_some() {
            continue;
        }
        let Some(origin) = pkg.source.strip_prefix("registry+") else {
            continue;
        };
        if pkg.is_lpm {
            if crate::npm_public_source::is_lpm_registry_origin(origin, client) {
                missing_lpm.insert(pkg.name.clone());
            }
        } else {
            let route = route_table.route_for_package(&pkg.name);
            if let Some(origin_key) = npm_origin_matches_route(origin, &route, client) {
                missing_npm.entry(pkg.name.clone()).or_insert(None);
                let origins = authorized_npm_origins.entry(pkg.name.clone()).or_default();
                if !origins.contains(&origin_key) {
                    origins.push(origin_key);
                }
            }
        }
    }
    if missing_npm.is_empty() && missing_lpm.is_empty() {
        return Ok(());
    }
    let hydrated_npm_raw = if missing_npm.is_empty() {
        HashMap::new()
    } else {
        crate::release_age_config::hydrate_missing_publish_times(client, route_table, &missing_npm)
            .await?
    };
    let mut hydrated_npm: HashMap<(String, String), Arc<lpm_registry::ReleaseTimeMetadata>> =
        HashMap::new();
    for (name, rt) in hydrated_npm_raw {
        if let Some(origins) = authorized_npm_origins.get(&name) {
            for origin_key in origins {
                hydrated_npm.insert((origin_key.clone(), name.clone()), Arc::clone(&rt));
            }
        }
    }

    const LPM_HYDRATE_CONCURRENCY: usize = 16;
    let lpm_results: Vec<(String, lpm_registry::PackageMetadata)> =
        futures::stream::iter(missing_lpm.into_iter().map(|name| async move {
            let parsed = lpm_common::PackageName::parse(&name)?;
            let meta = client.get_package_metadata(&parsed).await?;
            Ok::<(String, lpm_registry::PackageMetadata), LpmError>((name, meta))
        }))
        .buffer_unordered(LPM_HYDRATE_CONCURRENCY)
        .try_collect()
        .await?;
    let hydrated_lpm: HashMap<String, lpm_registry::PackageMetadata> =
        lpm_results.into_iter().collect();

    for pkg in packages.iter_mut() {
        if pkg.registry_published_at.is_some() {
            continue;
        }
        let Some(origin) = pkg.source.strip_prefix("registry+") else {
            continue;
        };
        if pkg.is_lpm {
            if crate::npm_public_source::is_lpm_registry_origin(origin, client)
                && let Some(ts) = hydrated_lpm
                    .get(&pkg.name)
                    .and_then(|meta| meta.time.get(&pkg.version))
            {
                pkg.registry_published_at = Some(ts.clone());
            }
        } else if let Some(origin_key) = normalized_registry_base_url(origin)
            && let Some(ts) = hydrated_npm
                .get(&(origin_key, pkg.name.clone()))
                .and_then(|rt| rt.time.get(&pkg.version))
        {
            pkg.registry_published_at = Some(ts.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn select_lockfile_install_plan(
    input: LockfileSelectionInput<'_>,
) -> Result<Option<LockfileFastPath>, LpmError> {
    select_lockfile_install_plan_inner(input, true)
}

fn select_lockfile_install_plan_inner(
    input: LockfileSelectionInput<'_>,
    enforce_before_cutoff: bool,
) -> Result<Option<LockfileFastPath>, LpmError> {
    // A replay of rows that don't record the copies would link stale or
    // missing ones, and its own checks would blame the rows' sources.
    let copy_record = input.member_copies.check_at(input.lockfile_path);
    if input.frozen_lockfile_active {
        if !copy_record.is_empty() {
            return Err(copy_record.frozen_error());
        }
        if let Ok(lockfile) = workspace_lockfile::read_metadata_shared(input.lockfile_path)
            && lockfile.metadata.lockfile_version
                < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        {
            if lockfile.metadata.resolved_with.as_deref()
                == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
            {
                return Err(LpmError::Lockfile(format!(
                    "Frozen lockfile mismatch\n  lockfile    v{} (unfinalized migration seed)\n  reason      this lockfile was converted by `lpm migrate` and has no exact package-instance graph yet\n  hint        run `lpm install --no-frozen-lockfile` once locally and commit the updated lpm.lock",
                    lockfile.metadata.lockfile_version,
                )));
            }
            return Err(LpmError::Lockfile(format!(
                "Frozen lockfile mismatch\n  lockfile    v{}\n  required    v{}\n  hint        this lockfile has no exact package-instance graph; run `lpm install` locally and commit the upgraded lpm.lock",
                lockfile.metadata.lockfile_version,
                lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES,
            )));
        }
        let candidate = try_lockfile_fast_path_with_optional_roots(
            TryLockfileFastPathInput {
                lockfile_path: input.lockfile_path,
                deps: input.deps,
                optional_root_names: input.optional_root_names,
                catalog_resolutions: input.catalog_resolutions,
                workspace: input.workspace,
                route_table: input.route_table,
                client: input.client,
                gate_stats: input.gate_stats,
                accept_unsafe_sources: false,
                allow_cold_unverified_empty_tarball: true,
                overrides: input.overrides,
                auto_install_peers: input.auto_install_peers,
                store_context: Some((input.lpm_root, input.store_version)),
                linked_member_dirs: input.linked_member_dirs,
            },
        )
        .ok_or_else(|| {
            if let Some(registry_error) = diagnose_frozen_registry_route_mismatch(&input) {
                return registry_error;
            }
            LpmError::Lockfile(format!(
                "Frozen lockfile mismatch\n  lockfile    lpm.lock\n  hint        lockfile cannot satisfy the current manifest; {}",
                super::frozen_mismatch_hint()
            ))
        })?;
        if lockfile_needs_peer_state_repair(&candidate.lockfile, input.auto_install_peers) {
            return Err(LpmError::Lockfile(format!(
                "Frozen lockfile mismatch\n  lockfile    v{}\n  required    v{}\n  hint        run `lpm install` locally and commit the upgraded lpm.lock",
                candidate.lockfile.metadata.lockfile_version,
                lpm_lockfile::LOCKFILE_VERSION,
            )));
        }
        if lockfile_needs_dependency_engine_repair(&candidate.lockfile) {
            return Err(LpmError::Lockfile(format!(
                "Frozen lockfile mismatch\n  lockfile    v{}\n  required    v{}\n  hint        run `lpm install` locally and commit the upgraded lpm.lock",
                candidate.lockfile.metadata.lockfile_version,
                lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES,
            )));
        }
        if let Some(member) =
            member_required_but_locked_optional(&candidate.packages, input.required_member_sources)
        {
            return Err(stale_member_optionality_error(member));
        }
        let copies = copies_lacking_member_edges(&input, &candidate);
        if !copies.is_empty() {
            return Err(LpmError::Lockfile(format!(
                "Frozen lockfile mismatch\n  lockfile    lpm.lock\n  hint        lpm.lock doesn't link the workspace members the copied {} {} {} from {} own store {}, as store v1 writes it; run `lpm install` locally and commit lpm.lock",
                if copies.len() == 1 {
                    "folder"
                } else {
                    "folders"
                },
                copies.join(", "),
                if copies.len() == 1 { "needs" } else { "need" },
                if copies.len() == 1 { "its" } else { "their" },
                if copies.len() == 1 {
                    "entry"
                } else {
                    "entries"
                },
            )));
        }
        enforce_block_exotic_subdeps_on_install_packages(
            &candidate.packages,
            input.lockfile_path.parent().unwrap_or(Path::new(".")),
            input.workspace_members,
            input.block_exotic_subdeps,
        )?;
        if enforce_before_cutoff {
            enforce_before_cutoff_on_install_packages(
                &candidate.packages,
                input.before_cutoff_nanos,
            )?;
        }
        if lockfile_needs_scoped_peer_refresh_with_install_packages(
            &candidate.lockfile,
            &candidate.packages,
        ) && !input.json_output
        {
            output::info(
                "Lockfile was written before scoped peer resolution; replaying recorded bindings. Run `lpm install` locally to refresh peer bindings.",
            );
        }
        return Ok(Some(candidate));
    }

    if input.force
        || input.overrides_changed
        || input.workspace_root_provider_state_changed
        || input.importer_snapshot_changed
        || input.is_add_invocation
    {
        return Ok(None);
    }
    if !copy_record.is_empty() {
        if !input.json_output {
            output::info(copy_record.resolving_again());
        }
        return Ok(None);
    }

    let candidate = try_lockfile_fast_path_with_optional_roots(TryLockfileFastPathInput {
        lockfile_path: input.lockfile_path,
        deps: input.deps,
        optional_root_names: input.optional_root_names,
        catalog_resolutions: input.catalog_resolutions,
        workspace: input.workspace,
        route_table: input.route_table,
        client: input.client,
        gate_stats: input.gate_stats,
        accept_unsafe_sources: false,
        allow_cold_unverified_empty_tarball: input.allow_cold_empty_tarball_replay,
        overrides: input.overrides,
        auto_install_peers: input.auto_install_peers,
        store_context: Some((input.lpm_root, input.store_version)),
        linked_member_dirs: input.linked_member_dirs,
    });
    if let Some(fast) = &candidate
        && !copies_lacking_member_edges(&input, fast).is_empty()
    {
        if !input.json_output {
            output::info(
                "Lockfile doesn't link the workspace members copied folders need from their own store entries; resolving again.",
            );
        }
        return Ok(None);
    }
    match candidate {
        Some(fast) if !fast.linked_member_copies.is_empty() => {
            if !input.json_output {
                let copies = &fast.linked_member_copies;
                let linking = "link them to their directories";
                let (what, why) = match (copies.members.is_empty(), copies.links.is_empty()) {
                    (false, true) => ("workspace members as copies", linking),
                    (true, false) => ("`link:` dependencies as copies", linking),
                    (false, false) => (
                        "workspace members and `link:` dependencies as copies",
                        linking,
                    ),
                    (true, true) => (
                        "`link:` dependencies from before their folders held a package.json",
                        "record their manifests",
                    ),
                };
                output::info(&format!(
                    "Lockfile records {what}; resolving again to {why}."
                ));
            }
            Ok(None)
        }
        Some(fast)
            if lockfile_needs_peer_state_repair(&fast.lockfile, input.auto_install_peers) =>
        {
            if !input.json_output {
                output::info(
                    "Lockfile is in an older format; rebuilding to capture \
                     peer auto-install state. Subsequent installs will be fast.",
                );
            }
            Ok(None)
        }
        Some(fast)
            if lockfile_needs_scoped_peer_refresh_with_install_packages(
                &fast.lockfile,
                &fast.packages,
            ) =>
        {
            if !input.json_output {
                output::info(
                    "Lockfile was written before scoped peer resolution; re-binding peers with locked versions. Subsequent installs will be fast.",
                );
            }
            Ok(None)
        }
        Some(fast)
            if member_required_but_locked_optional(
                &fast.packages,
                input.required_member_sources,
            )
            .is_some() =>
        {
            Ok(None)
        }
        Some(fast) if lockfile_needs_dependency_engine_repair(&fast.lockfile) => {
            if !input.json_output {
                output::info(
                    "Lockfile is in an older format; rebuilding to capture dependency engine constraints. Subsequent installs will be fast.",
                );
            }
            Ok(None)
        }
        Some(fast)
            if locked_packages_violate_before_cutoff(&fast.packages, input.before_cutoff_nanos) =>
        {
            if !input.json_output {
                output::info(
                    "Lockfile contains packages published after `--before` or missing publish timestamps; resolving again.",
                );
            }
            Ok(None)
        }
        Some(fast) => {
            enforce_block_exotic_subdeps_on_install_packages(
                &fast.packages,
                input.lockfile_path.parent().unwrap_or(Path::new(".")),
                input.workspace_members,
                input.block_exotic_subdeps,
            )?;
            Ok(Some(fast))
        }
        None => Ok(None),
    }
}

/// The copied folders of `candidate`'s graph that lack an edge to a
/// workspace member they need (see [`copies_missing_member_edges`]), when
/// the install links members from copies' entries.
fn copies_lacking_member_edges(
    input: &LockfileSelectionInput<'_>,
    candidate: &LockfileFastPath,
) -> Vec<String> {
    match (input.members_copies_reach, input.lockfile_path.parent()) {
        (Some(members), Some(base_dir)) => copies_missing_member_edges(
            &candidate.packages,
            base_dir,
            members,
            &candidate.local_source_specs,
        ),
        _ => Vec::new(),
    }
}

/// A workspace member the project requires that the lockfile records as
/// optional: the lockfile was resolved while the member was optional, so
/// the flags of what the member requires are out of date too.
pub(super) fn member_required_but_locked_optional<'p>(
    packages: &'p [InstallPackage],
    required_member_sources: &HashSet<String>,
) -> Option<&'p InstallPackage> {
    if required_member_sources.is_empty() {
        return None;
    }
    packages
        .iter()
        .find(|package| package.optional && required_member_sources.contains(&package.source))
}

fn stale_member_optionality_error(member: &InstallPackage) -> LpmError {
    LpmError::Lockfile(format!(
        "Frozen lockfile mismatch\n  lockfile    lpm.lock\n  hint        lpm.lock records workspace member {} as optional, but this project requires it; run `lpm install` locally and commit lpm.lock",
        member.name
    ))
}

pub(super) struct OnlineLockfileWritePhaseInput<'a> {
    pub(super) project_dir: &'a Path,
    pub(super) lockfile_path: &'a Path,
    pub(super) used_lockfile: bool,
    pub(super) resolved_with: &'a str,
    pub(super) auto_isolated_peer_conflicts: bool,
    pub(super) packages_for_lockfile: &'a [InstallPackage],
    pub(super) deps: &'a HashMap<String, String>,
    pub(super) ambient_peer_installs_for_lockfile: &'a [String],
    pub(super) removed_peers_for_lockfile:
        &'a std::collections::BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
    pub(super) catalog_resolutions: &'a [lpm_workspace::CatalogProtocolResolution],
    pub(super) dependency_catalog_resolution_count: usize,
    /// The versions of the workspace members the install links, under the
    /// names it links them, for the catalog entries that name them.
    pub(super) linked_member_versions: &'a HashMap<String, String>,
    pub(super) override_catalog_resolutions: &'a [lpm_workspace::CatalogProtocolResolution],
    pub(super) applied_overrides: &'a [OverrideHit],
    pub(super) current_lockfile_patches: &'a lpm_lockfile::LockfilePatches,
    pub(super) current_importer_snapshot: &'a lpm_lockfile::ImporterSnapshot,
    pub(super) verified_provenance:
        &'a std::collections::BTreeMap<String, lpm_lockfile::LockedProvenance>,
    pub(super) frozen_lockfile_active: bool,
    pub(super) fast_path_lockfile: Option<Arc<lpm_lockfile::Lockfile>>,
    pub(super) fresh_urls: &'a HashMap<String, String>,
    pub(super) proven_pins: &'a HashMap<String, ProvenPin>,
    pub(super) repaired_integrities: &'a HashMap<String, String>,
    /// How many locked tarball URLs the replay set aside for carrying a
    /// query or a fragment.
    pub(super) unrecordable_tarball_hints: u64,
    pub(super) obsolete_binary_lockfile: bool,
    pub(super) skip_write_when_unchanged: bool,
    pub(super) json_output: bool,
}

#[derive(Default)]
pub(super) struct OnlineLockfileWritePhaseResult {
    pub(super) write_ms: u128,
    pub(super) write_count: u64,
    pub(super) committed_lockfile: Option<Arc<lpm_lockfile::Lockfile>>,
    pub(super) committed_stamp: Option<(u64, std::time::SystemTime)>,
}

fn lockfile_stamp(path: &Path) -> Option<(u64, std::time::SystemTime)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

impl OnlineLockfileWritePhaseResult {
    fn record_write(&mut self, write_ms: u128) {
        self.write_ms = self.write_ms.saturating_add(write_ms);
        self.write_count = self.write_count.saturating_add(1);
    }
}

#[cfg(test)]
pub(super) fn build_fresh_resolved_lockfile(
    input: &OnlineLockfileWritePhaseInput<'_>,
) -> Result<lpm_lockfile::Lockfile, LpmError> {
    fresh_resolved_lockfile_with_policy(input, false)
}

pub(super) fn build_fresh_resolved_lockfile_with_publish_time_policy(
    input: &OnlineLockfileWritePhaseInput<'_>,
    record_publish_times: bool,
) -> Result<lpm_lockfile::Lockfile, LpmError> {
    fresh_resolved_lockfile_with_policy(input, record_publish_times)
}

pub(super) fn persist_lockfile_without_linking(
    lockfile: &lpm_lockfile::Lockfile,
    lockfile_path: &Path,
) -> Result<bool, LpmError> {
    if workspace_lockfile::stage(lockfile) {
        return Ok(false);
    }
    if lpm_lockfile::Lockfile::read_shared(lockfile_path)
        .ok()
        .as_deref()
        == Some(lockfile)
    {
        lpm_lockfile::remove_obsolete_binary_lockfile(lockfile_path).map_err(|e| {
            LpmError::Lockfile(format!("failed to remove obsolete binary lockfile: {e}"))
        })?;
        return Ok(false);
    }
    let _ = write_lockfile_and_measure(lockfile, lockfile_path, "write")?;
    Ok(true)
}

pub(super) fn run_online_lockfile_write_phase_with_publish_time_policy(
    input: OnlineLockfileWritePhaseInput<'_>,
    record_publish_times: bool,
) -> Result<OnlineLockfileWritePhaseResult, LpmError> {
    run_online_lockfile_write_phase_inner(input, record_publish_times)
}

fn run_online_lockfile_write_phase_inner(
    input: OnlineLockfileWritePhaseInput<'_>,
    record_publish_times: bool,
) -> Result<OnlineLockfileWritePhaseResult, LpmError> {
    let mut result = OnlineLockfileWritePhaseResult::default();

    if !input.used_lockfile {
        let lockfile = fresh_resolved_lockfile_with_policy(&input, record_publish_times)?;
        if input.skip_write_when_unchanged
            && !workspace_lockfile::active()
            && !input.obsolete_binary_lockfile
            && lpm_lockfile::Lockfile::read_shared(input.lockfile_path)
                .ok()
                .as_deref()
                == Some(&lockfile)
        {
            result.committed_stamp = lockfile_stamp(input.lockfile_path);
            result.committed_lockfile = Some(Arc::new(lockfile));
            return Ok(result);
        }
        result.record_write(write_lockfile_and_measure(
            &lockfile,
            input.lockfile_path,
            "write",
        )?);
        if !workspace_lockfile::active() {
            result.committed_stamp = lockfile_stamp(input.lockfile_path);
            result.committed_lockfile = Some(Arc::new(lockfile));
        }
        return Ok(result);
    }

    if !input.frozen_lockfile_active
        && let Some(lockfile) = input.fast_path_lockfile
    {
        let refreshed_urls =
            refreshed_tarball_urls(&lockfile, input.lockfile_path, input.fresh_urls)?;
        let (lockfile, write_ms) = rewrite_fast_path_lockfile_if_needed(
            lockfile,
            input.lockfile_path,
            input.current_lockfile_patches,
            input.current_importer_snapshot,
            FetchWritebacks {
                tarball_urls: &refreshed_urls,
                proven_pins: input.proven_pins,
                repaired_integrities: input.repaired_integrities,
                unrecordable_tarball_hints: input.unrecordable_tarball_hints,
            },
            input.obsolete_binary_lockfile,
            input.json_output,
        )?;
        if let Some(write_ms) = write_ms {
            result.record_write(write_ms);
        }
        if !workspace_lockfile::active() {
            result.committed_stamp = lockfile_stamp(input.lockfile_path);
            result.committed_lockfile = Some(lockfile);
        }
    } else if !workspace_lockfile::active()
        && let Some(lockfile) = input.fast_path_lockfile
    {
        result.committed_stamp = lockfile_stamp(input.lockfile_path);
        result.committed_lockfile = Some(lockfile);
    }

    Ok(result)
}

fn fresh_resolved_lockfile_with_policy(
    input: &OnlineLockfileWritePhaseInput<'_>,
    record_publish_times: bool,
) -> Result<lpm_lockfile::Lockfile, LpmError> {
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver(input.resolved_with);
    lockfile.metadata.auto_isolated_peer_conflicts = input.auto_isolated_peer_conflicts;

    let persisted_packages = input.packages_for_lockfile;
    let prior_lockfile = workspace_lockfile::read_full_shared(input.lockfile_path).ok();
    let prior_unpacked_sizes = prior_lockfile.as_ref().map_or_else(HashMap::new, |prior| {
        index_prior_unpacked_sizes(&prior.packages)
    });
    let prior_published_at = prior_lockfile.as_ref().map_or_else(HashMap::new, |prior| {
        index_prior_published_at_from_lockfile(prior)
    });
    let workspace_prior_published_at: std::cell::OnceCell<
        Option<Arc<workspace_lockfile::WorkspacePublishTimeMap>>,
    > = std::cell::OnceCell::new();

    let mut locked_packages = Vec::with_capacity(persisted_packages.len());
    for package in persisted_packages {
        verify_local_manifest_fingerprint(input.project_dir, package)?;
        let mut locked_package = locked_package_from_install_package(package);
        preserve_prior_unpacked_size(&mut locked_package, &prior_unpacked_sizes);
        normalize_locked_publish_time_with_workspace_fallback(
            &mut locked_package,
            record_publish_times,
            &prior_published_at,
            || {
                workspace_prior_published_at
                    .get_or_init(workspace_lockfile::active_existing_publish_times)
                    .as_deref()
            },
        );
        locked_packages.push(locked_package);
    }
    lockfile.set_packages(locked_packages);
    if keeps_a_row_without_recorded_optional_edges(persisted_packages) {
        lockfile
            .set_lockfile_version(lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
            .map_err(|error| LpmError::Lockfile(error.to_string()))?;
    }

    lockfile.root_aliases = root_aliases_for_lockfile(persisted_packages, input.deps);
    lockfile.root_resolutions = root_resolutions_for_lockfile(persisted_packages);
    lockfile.ambient_peer_installs = input.ambient_peer_installs_for_lockfile.to_vec();
    if !input.removed_peers_for_lockfile.is_empty() {
        let persisted_ids: HashSet<_> = persisted_packages
            .iter()
            .filter_map(|package| package.instance_id)
            .collect();
        lockfile.removed_peers = input
            .removed_peers_for_lockfile
            .iter()
            .filter(|(id, peers)| persisted_ids.contains(id) && !peers.is_empty())
            .map(|(id, peers)| (*id, peers.clone()))
            .collect();
    }
    let dependency_catalog_resolutions: Vec<_> = input.catalog_resolutions
        [..input.dependency_catalog_resolution_count]
        .iter()
        .filter(|resolution| {
            !input
                .current_importer_snapshot
                .optional_dependencies
                .contains_key(&resolution.package_name)
                || (lockfile
                    .root_resolutions
                    .contains_key(&resolution.package_name)
                    && !lockfile
                        .ambient_peer_installs
                        .contains(&resolution.package_name))
        })
        .cloned()
        .collect();
    let lockfile_catalog_resolutions = catalog_resolutions_for_lockfile(
        &dependency_catalog_resolutions,
        input.override_catalog_resolutions,
        input.applied_overrides,
        persisted_packages,
        input.linked_member_versions,
    );
    lockfile.catalogs = catalog_snapshot_from_install_packages(
        &lockfile_catalog_resolutions,
        persisted_packages,
        input.linked_member_versions,
    )?;
    lockfile.patches = input.current_lockfile_patches.clone();
    lockfile.provenance = input.verified_provenance.clone();
    record_locked_runtimes(
        input.project_dir,
        prior_lockfile.as_deref().map(|lf| &lf.runtimes),
        &mut lockfile.runtimes,
    )?;
    lockfile
        .importers
        .insert(".".to_string(), input.current_importer_snapshot.clone());
    lockfile.metadata.scoped_peers = lockfile.has_peer_or_local_directory_state();

    Ok(lockfile)
}

pub(super) fn record_locked_runtimes(
    project_dir: &Path,
    prior_runtimes: Option<&lpm_lockfile::LockfileRuntimes>,
    out: &mut lpm_lockfile::LockfileRuntimes,
) -> Result<(), LpmError> {
    // Workspace-level `[runtimes]` lives on the workspace root importer; skip
    // per-member probes during workspace installs so members don't repeat I/O.
    if workspace_lockfile::active()
        && let Some(root) = workspace_lockfile::active_workspace_root()
        && !lpm_workspace::is_same_directory(&root, project_dir)
    {
        return Ok(());
    }
    let Ok(detected) = lpm_runtime::detect::detect_runtime_versions(project_dir) else {
        return Ok(());
    };
    record_locked_runtimes_for_detected(&detected, prior_runtimes, out)
}

fn record_locked_runtimes_for_detected(
    detected: &[lpm_runtime::detect::DetectedRuntimeVersion],
    prior_runtimes: Option<&lpm_lockfile::LockfileRuntimes>,
    out: &mut lpm_lockfile::LockfileRuntimes,
) -> Result<(), LpmError> {
    for entry in detected {
        let runtime_key = entry.runtime.as_str();
        let prior = prior_runtimes.and_then(|runtimes| runtimes.get(runtime_key));
        let prior_matches_spec = prior.is_some_and(|r| {
            let single = [r.version.clone()];
            lpm_runtime::find_matching_installed(entry.runtime, &entry.spec, &single).is_some()
                || (entry.runtime == lpm_runtime::detect::RuntimeKind::Node
                    && lpm_runtime::node::is_channel_spec(&entry.spec)
                    && !lpm_runtime::node::has_cached_index())
        });

        // Prefer the prior locked version if it still satisfies the spec so
        // developers with different locally installed versions don't churn lpm.lock.
        let version = if let Some(prior_rt) = prior.filter(|_| prior_matches_spec) {
            prior_rt.version.clone()
        } else {
            let installed = match entry.runtime {
                lpm_runtime::detect::RuntimeKind::Node => {
                    lpm_runtime::node::list_installed().unwrap_or_default()
                }
                lpm_runtime::detect::RuntimeKind::Bun => {
                    lpm_runtime::bun::list_installed().unwrap_or_default()
                }
            };
            let Some(found) =
                lpm_runtime::find_matching_installed(entry.runtime, &entry.spec, &installed)
            else {
                continue;
            };
            found
        };

        let preserved_prior_version = prior.is_some_and(|r| r.version == version);
        let mut checksums = prior
            .filter(|r| r.version == version)
            .map(|r| r.checksums.clone())
            .unwrap_or_default();
        if let Some(meta) =
            lpm_runtime::download::read_installed_runtime_checksums(entry.runtime, &version)
        {
            fn normalize_sha256_hex(raw: &str) -> &str {
                let trimmed = raw.trim();
                trimmed
                    .strip_prefix("sha256-")
                    .or_else(|| trimmed.strip_prefix("sha256:"))
                    .unwrap_or(trimmed)
            }
            let mut merge_checksum = |filename: String, sha: String| -> Result<(), LpmError> {
                if !lpm_runtime::download::is_valid_runtime_checksum_entry(&filename, &sha) {
                    return Ok(());
                }
                if let Some(existing) = checksums.get(&filename) {
                    if !normalize_sha256_hex(existing)
                        .eq_ignore_ascii_case(normalize_sha256_hex(&sha))
                    {
                        return Err(LpmError::Runtime(format!(
                            "installed {}@{version} checksum for {filename} ({sha}) conflicts with lpm.lock ({existing}); remove it with `lpm use --remove {}@{version}` and rerun to reinstall against the locked checksum",
                            entry.runtime, entry.runtime
                        )));
                    }
                } else {
                    checksums.insert(filename, sha);
                }
                Ok(())
            };
            for (filename, sha) in meta.platform_checksums {
                merge_checksum(filename, sha)?;
            }
            let own_sha = format!("sha256-{}", normalize_sha256_hex(&meta.sha256));
            merge_checksum(meta.filename, own_sha)?;
        }
        if !checksums.is_empty() || preserved_prior_version {
            out.insert(
                runtime_key.to_string(),
                lpm_lockfile::LockfileRuntime { version, checksums },
            );
        }
    }
    Ok(())
}

const RUNTIME_LOCK_SYNC_STAMP_FILE: &str = "runtime-lock-sync";

/// Whether an error returned by [`sync_locked_runtimes_in_existing_lockfile`]
/// indicates an integrity/checksum conflict between an installed managed
/// runtime and `lpm.lock` that callers MUST propagate rather than ignore.
pub fn is_runtime_checksum_conflict_error(error: &LpmError) -> bool {
    lpm_runtime::download::is_locked_checksum_or_sidecar_error(error)
        || error.to_string().contains("conflicts with lpm.lock")
}

fn format_file_stamp(stamp: Option<super::sync_noop::FileStamp>) -> String {
    match stamp {
        Some(s) => serde_json::to_string(&s).unwrap_or_else(|_| "err".to_string()),
        None => "none".to_string(),
    }
}

fn compute_runtime_lock_sync_stamp(
    lock_stamp: super::sync_noop::FileStamp,
    detected: &[lpm_runtime::detect::DetectedRuntimeVersion],
) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"lpm-runtime-lock-sync-v1\0");
    hasher.update(format_file_stamp(Some(lock_stamp)).as_bytes());
    hasher.update(b"\0");
    for entry in detected {
        if !entry.is_runtime_selector() {
            continue;
        }
        let runtime_key = entry.runtime.as_str();
        let (matching, channel_index_uncached): (Vec<String>, bool) = match entry.runtime {
            lpm_runtime::detect::RuntimeKind::Node => {
                let installed = lpm_runtime::node::list_installed().unwrap_or_default();
                let res =
                    lpm_runtime::node::matching_installed_for_sync_stamp(&entry.spec, &installed);
                (res.versions, res.channel_index_uncached)
            }
            lpm_runtime::detect::RuntimeKind::Bun => {
                let installed = lpm_runtime::bun::list_installed().unwrap_or_default();
                let normalized = lpm_runtime::bun::normalize_spec(&entry.spec);
                let mut matched: Vec<String> = if normalized.eq_ignore_ascii_case("latest") {
                    installed
                } else if let Ok(range) = lpm_semver::StrictVersionReq::parse(normalized) {
                    installed
                        .into_iter()
                        .filter(|raw| {
                            lpm_semver::Version::parse(raw).is_ok_and(|v| range.matches(&v))
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                matched.sort_unstable();
                (matched, false)
            }
        };
        hasher.update(runtime_key.as_bytes());
        hasher.update(b"=");
        hasher.update(entry.spec.trim().as_bytes());
        hasher.update(if channel_index_uncached {
            b"|idx:uncached@".as_slice()
        } else {
            b"|idx:cached@".as_slice()
        });
        if matching.is_empty() {
            hasher.update(b"uninstalled");
        } else {
            for version in &matching {
                hasher.update(version.as_bytes());
                hasher.update(b":");
                let sidecar_path = match entry.runtime {
                    lpm_runtime::detect::RuntimeKind::Node => {
                        lpm_runtime::node::node_version_dir(version)
                            .ok()
                            .map(|dir| dir.join(".lpm-archive.json"))
                    }
                    lpm_runtime::detect::RuntimeKind::Bun => {
                        lpm_runtime::bun::bun_version_dir(version)
                            .ok()
                            .map(|dir| dir.join(".lpm-archive.json"))
                    }
                };
                let sidecar_stamp = sidecar_path
                    .as_deref()
                    .and_then(super::sync_noop::lockfile_stamp_for_path);
                hasher.update(format_file_stamp(sidecar_stamp).as_bytes());
                hasher.update(b";");
            }
        }
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn write_runtime_lock_sync_stamp(lockfile_dir: &Path, stamp: &str) {
    let Ok(state_dir) = lpm_common::ensure_project_state_dir(lockfile_dir) else {
        return;
    };
    let path = state_dir.join(RUNTIME_LOCK_SYNC_STAMP_FILE);
    let _ = lpm_common::write_file_atomic_with_options(
        &path,
        stamp.as_bytes(),
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    );
}

fn read_runtime_lock_sync_stamp(lockfile_dir: &Path) -> Option<String> {
    let path = lockfile_dir.join(".lpm").join(RUNTIME_LOCK_SYNC_STAMP_FILE);
    lpm_common::read_text_file_capped(&path, 1024)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn projected_lockfile_toml_for_dir(
    lockfile: &lpm_lockfile::Lockfile,
    lockfile_dir: &Path,
    target_dir: &Path,
) -> Option<String> {
    if !lockfile.has_workspace_projections() {
        return None;
    }
    let importer = if target_dir == lockfile_dir {
        ".".to_string()
    } else {
        target_dir
            .strip_prefix(lockfile_dir)
            .ok()?
            .to_string_lossy()
            .replace('\\', "/")
    };
    let projected = lockfile.project_importer(&importer).ok()?;
    projected.to_toml().ok()
}

/// Synchronize `[runtimes]` entries in an existing `lpm.lock` (at the owning
/// workspace root if inside a workspace, else `project_dir`) so newly installed
/// or pinned managed runtimes have their resolved version and platform archive
/// SHA-256 checksums recorded even when `lpm install` is a no-op or a runtime
/// is pinned via `lpm use`.
///
/// Fast-paths without reading `lpm.lock` or touching disk when
/// `allow_lockfile_sync` is false, no runtime is pinned, no `lpm.lock` exists,
/// or `.lpm/runtime-lock-sync` confirms `[runtimes]` is already synchronized
/// for the current lockfile and installed runtime sidecar stamps. When an
/// update is needed, acquires the project install lock, rewrites the exact
/// lockfile path that was read, and refreshes `.lpm/workspace-sync-noop.json`
/// and `.lpm/install-hash` (using each member's projected lockfile in
/// workspaces) so subsequent installs remain up to date.
///
/// Callers MUST pass `allow_lockfile_sync = false` under `--frozen-lockfile`,
/// `lpm ci`, `CI=true`, and `lpm run`.
pub fn sync_locked_runtimes_in_existing_lockfile(
    project_dir: &Path,
    allow_lockfile_sync: bool,
) -> Result<bool, LpmError> {
    if !allow_lockfile_sync {
        return Ok(false);
    }
    let lockfile_root = crate::workspace_discovery_cache::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .unwrap_or_else(|| project_dir.to_path_buf());
    let root_detected =
        lpm_runtime::detect::detect_runtime_versions(&lockfile_root).unwrap_or_default();
    let root_has_selector = root_detected
        .iter()
        .any(|entry| entry.is_runtime_selector());
    let project_has_selector = if !root_has_selector && lockfile_root != project_dir {
        lpm_runtime::detect::detect_runtime_versions(project_dir)
            .is_ok_and(|detected| detected.iter().any(|entry| entry.is_runtime_selector()))
    } else {
        false
    };
    if !root_has_selector && !project_has_selector {
        return Ok(false);
    }

    // Zero-read fast path for repeated warm no-op installs: check the
    // lightweight `.lpm/runtime-lock-sync` stamp against `stat(lpm.lock)` and
    // installed runtime sidecar stamps before reading a multi-MB `lpm.lock`.
    // Only applies when `project_dir` does not have its own nested standalone
    // `lpm.lock` distinct from the workspace root.
    let probable_lock_path = lockfile_root.join(lpm_lockfile::LOCKFILE_NAME);
    let local_lock_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let pre_root_lock_stamp = super::sync_noop::lockfile_stamp_for_path(&probable_lock_path);
    let uses_root_lock =
        lpm_workspace::is_same_directory(&lockfile_root, project_dir) || !local_lock_path.is_file();
    if uses_root_lock
        && root_has_selector
        && let Some(root_stamp) = pre_root_lock_stamp
    {
        let expected_stamp = compute_runtime_lock_sync_stamp(root_stamp, &root_detected);
        if read_runtime_lock_sync_stamp(&lockfile_root).as_deref() == Some(expected_stamp.as_str())
        {
            return Ok(false);
        }
    }

    // Stat local lockfile path BEFORE reading `[runtimes]` so we only persist a
    // fast-path stamp if the file was not concurrently modified.
    let pre_local_lock_stamp = super::sync_noop::lockfile_stamp_for_path(&local_lock_path);

    // Read only `[runtimes]` without parsing `[packages]`.
    let Ok((candidate_lockfile_path, existing_runtimes)) =
        lpm_lockfile::Lockfile::read_project_runtimes_with_path(project_dir)
    else {
        return Ok(false);
    };
    let pre_candidate_lock_stamp = if candidate_lockfile_path == probable_lock_path {
        pre_root_lock_stamp
    } else if candidate_lockfile_path == local_lock_path {
        pre_local_lock_stamp
    } else {
        None
    };
    let candidate_dir = candidate_lockfile_path
        .parent()
        .unwrap_or(project_dir)
        .to_path_buf();
    let candidate_detected = if candidate_dir == lockfile_root {
        root_detected
    } else {
        lpm_runtime::detect::detect_runtime_versions(&candidate_dir).unwrap_or_default()
    };
    let mut fast_updated = lpm_lockfile::LockfileRuntimes::new();
    record_locked_runtimes_for_detected(
        &candidate_detected,
        Some(&existing_runtimes),
        &mut fast_updated,
    )?;
    for (key, value) in &existing_runtimes {
        fast_updated
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
    if fast_updated == existing_runtimes {
        if let Some(verified_stamp) = pre_candidate_lock_stamp
            && super::sync_noop::lockfile_stamp_for_path(&candidate_lockfile_path)
                == Some(verified_stamp)
        {
            let stamp = compute_runtime_lock_sync_stamp(verified_stamp, &candidate_detected);
            write_runtime_lock_sync_stamp(&candidate_dir, &stamp);
        }
        return Ok(false);
    }

    let already_holds_lock =
        super::workspace_lockfile::current_task_holds_install_lock_for(&candidate_dir);
    let _install_lock = if already_holds_lock {
        None
    } else {
        let lock_path = lpm_common::project_install_lock(&candidate_dir);
        match lpm_common::try_acquire_exclusive_lock(lock_path) {
            Ok(Some(guard)) => Some(guard),
            Ok(None) | Err(_) => return Ok(false),
        }
    };

    let Ok((mut actual_lockfile_path, mut lockfile)) =
        lpm_lockfile::Lockfile::read_full_for_project_with_path(project_dir)
    else {
        return Ok(false);
    };
    let actual_dir = actual_lockfile_path
        .parent()
        .unwrap_or(project_dir)
        .to_path_buf();
    let _actual_lock = if actual_dir == candidate_dir
        || super::workspace_lockfile::current_task_holds_install_lock_for(&actual_dir)
    {
        None
    } else {
        let lock_path = lpm_common::project_install_lock(&actual_dir);
        let guard = match lpm_common::try_acquire_exclusive_lock(lock_path) {
            Ok(Some(guard)) => guard,
            Ok(None) | Err(_) => return Ok(false),
        };
        // Re-read the owning lockfile AFTER acquiring `_actual_lock` to avoid
        // a TOCTOU race with concurrent writers on `actual_dir`.
        let Ok((reread_path, reread_lockfile)) =
            lpm_lockfile::Lockfile::read_full_for_project_with_path(project_dir)
        else {
            return Ok(false);
        };
        let reread_dir = reread_path.parent().unwrap_or(project_dir).to_path_buf();
        if reread_dir != actual_dir {
            return Ok(false);
        }
        actual_lockfile_path = reread_path;
        lockfile = reread_lockfile;
        Some(guard)
    };

    let pre_lock_stamp = super::sync_noop::lockfile_stamp_for_path(&actual_lockfile_path);
    let pre_lock_content = lpm_common::read_text_file_capped(
        &actual_lockfile_path,
        lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
    )
    .ok();

    let actual_detected = if actual_dir == candidate_dir {
        candidate_detected
    } else {
        lpm_runtime::detect::detect_runtime_versions(&actual_dir).unwrap_or_default()
    };
    let mut updated = lpm_lockfile::LockfileRuntimes::new();
    record_locked_runtimes_for_detected(&actual_detected, Some(&lockfile.runtimes), &mut updated)?;
    // Preserve any existing runtime entries whose selector is not currently overwritten.
    for (key, value) in &lockfile.runtimes {
        updated.entry(key.clone()).or_insert_with(|| value.clone());
    }
    if updated == lockfile.runtimes {
        if let Some(lock_stamp) = pre_lock_stamp {
            let stamp = compute_runtime_lock_sync_stamp(lock_stamp, &actual_detected);
            write_runtime_lock_sync_stamp(&actual_dir, &stamp);
        }
        return Ok(false);
    }
    let pre_lockfile = lockfile.clone();
    lockfile.runtimes = updated;
    lockfile.write_to_file(&actual_lockfile_path).map_err(|e| {
        LpmError::Lockfile(format!(
            "failed to update {}: {e}",
            actual_lockfile_path.display()
        ))
    })?;

    let post_lock_stamp = super::sync_noop::lockfile_stamp_for_path(&actual_lockfile_path);
    let target_dirs = super::sync_noop::refresh_workspace_sync_noop_lockfile_stamp(
        &actual_dir,
        pre_lock_stamp,
        post_lock_stamp,
    );
    if let Some(lock_stamp) = post_lock_stamp {
        let stamp = compute_runtime_lock_sync_stamp(lock_stamp, &actual_detected);
        write_runtime_lock_sync_stamp(&actual_dir, &stamp);
    }
    if let Some(pre_content) = pre_lock_content.as_deref()
        && let Ok(post_content) = lpm_common::read_text_file_capped(
            &actual_lockfile_path,
            lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
        )
    {
        let refresh_dir = |dir: &Path| {
            if let (Some(pre_proj), Some(post_proj)) = (
                projected_lockfile_toml_for_dir(&pre_lockfile, &actual_dir, dir),
                projected_lockfile_toml_for_dir(&lockfile, &actual_dir, dir),
            ) {
                let _ = crate::install_state::refresh_install_hash_after_lockfile_runtimes_sync(
                    dir,
                    &actual_lockfile_path,
                    &pre_proj,
                    &post_proj,
                );
            } else {
                let _ = crate::install_state::refresh_install_hash_after_lockfile_runtimes_sync(
                    dir,
                    &actual_lockfile_path,
                    pre_content,
                    &post_content,
                );
            }
        };
        refresh_dir(&actual_dir);
        for target_dir in target_dirs {
            if target_dir != actual_dir {
                refresh_dir(&target_dir);
            }
        }
        if project_dir != actual_dir {
            refresh_dir(project_dir);
        }
    }
    Ok(true)
}

fn verify_local_manifest_fingerprint(
    source_base_dir: &Path,
    package: &InstallPackage,
) -> Result<(), LpmError> {
    let changed = || {
        LpmError::DependencySource(format!(
            "local source for {}@{} changed during install; rerun `lpm install`",
            package.name, package.version
        ))
    };
    let source_path = match package.source_kind() {
        Ok(lpm_lockfile::Source::Directory { path }) => path,
        Ok(lpm_lockfile::Source::Link { path }) => {
            return if link_folder_still_matches(&source_base_dir.join(path), package)? {
                Ok(())
            } else {
                Err(changed())
            };
        }
        Ok(_) | Err(_) => return Ok(()),
    };
    let expected = package.manifest_fingerprint.as_deref().ok_or_else(|| {
        LpmError::Lockfile(format!(
            "local package {}@{} has no resolution-time manifest fingerprint",
            package.name, package.version
        ))
    })?;
    if local_folder_manifest_matches(
        &source_base_dir.join(source_path),
        &package.name,
        &package.version,
        expected,
    )? {
        Ok(())
    } else {
        Err(changed())
    }
}

pub(super) fn locked_package_from_install_package(
    package: &InstallPackage,
) -> lpm_lockfile::LockedPackage {
    let dependencies = package
        .dependencies
        .iter()
        .map(|(dep_name, dep_version)| format!("{dep_name}@{dep_version}"))
        .collect();
    let mut alias_dependencies: Vec<_> = package
        .aliases
        .iter()
        .map(|(local, target)| [local.clone(), target.clone()])
        .collect();
    alias_dependencies.sort_unstable_by(|left, right| {
        left[0].cmp(&right[0]).then_with(|| left[1].cmp(&right[1]))
    });
    let peer_edges = package.peers.clone();
    let tarball = if matches!(
        package.source_kind(),
        Ok(lpm_lockfile::Source::Registry { .. })
    ) {
        package
            .tarball_url
            .clone()
            .filter(|url| lpm_lockfile::is_recordable_tarball_hint(url))
    } else {
        None
    };

    lpm_lockfile::LockedPackage {
        instance_id: package.instance_id,
        dependency_targets: package
            .dependency_targets
            .iter()
            .map(|(local_name, target)| (local_name.clone(), *target))
            .collect(),
        peer_targets: package
            .peer_targets
            .iter()
            .map(|(local_name, target)| (local_name.clone(), *target))
            .collect(),
        name: package.name.clone(),
        version: package.version.clone(),
        source: Some(package.source.clone()),
        integrity: package.integrity.clone(),
        unpacked_size: package.unpacked_size,
        manifest_fingerprint: package.manifest_fingerprint.clone(),
        registry_signatures: lockfile_registry_signatures(&package.registry_signatures),
        registry_published_at: package.registry_published_at.clone(),
        os: package
            .platform
            .as_ref()
            .map_or_else(Vec::new, |platform| platform.os.clone()),
        cpu: package
            .platform
            .as_ref()
            .map_or_else(Vec::new, |platform| platform.cpu.clone()),
        libc: package
            .platform
            .as_ref()
            .map_or_else(Vec::new, |platform| platform.libc.clone()),
        node_engine: package.node_engine.clone(),
        optional: package.optional,
        dependencies,
        alias_dependencies,
        optional_dependencies: locked_optional_dependencies(package),
        peers: Vec::new(),
        peer_edges,
        tarball,
    }
}

type RegistryArtifactIdentity<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str);

fn registry_artifact_identity(
    package: &lpm_lockfile::LockedPackage,
) -> Option<RegistryArtifactIdentity<'_>> {
    let source = package
        .source
        .as_deref()
        .filter(|source| source.starts_with("registry+") && !source.is_empty())?;
    let integrity = package
        .integrity
        .as_deref()
        .filter(|integrity| !integrity.is_empty())?;
    let tarball = package
        .tarball
        .as_deref()
        .filter(|tarball| !tarball.is_empty())?;
    Some((
        package.name.as_str(),
        package.version.as_str(),
        source,
        integrity,
        tarball,
    ))
}

fn index_prior_unpacked_sizes(
    prior_packages: &[lpm_lockfile::LockedPackage],
) -> HashMap<RegistryArtifactIdentity<'_>, std::num::NonZeroU64> {
    let mut sizes = HashMap::with_capacity(prior_packages.len());
    for package in prior_packages {
        if let (Some(identity), Some(unpacked_size)) =
            (registry_artifact_identity(package), package.unpacked_size)
        {
            sizes.entry(identity).or_insert(unpacked_size);
        }
    }
    sizes
}

fn preserve_prior_unpacked_size(
    package: &mut lpm_lockfile::LockedPackage,
    prior_unpacked_sizes: &HashMap<RegistryArtifactIdentity<'_>, std::num::NonZeroU64>,
) {
    if package.unpacked_size.is_some() {
        return;
    }
    package.unpacked_size = registry_artifact_identity(package)
        .and_then(|identity| prior_unpacked_sizes.get(&identity).copied());
}

type PublishTimeIdentity<'a> = (&'a str, &'a str, &'a str, &'a str);

pub(super) fn publish_time_identity(
    package: &lpm_lockfile::LockedPackage,
) -> Option<PublishTimeIdentity<'_>> {
    let source = package
        .source
        .as_deref()
        .filter(|source| source.starts_with("registry+") && !source.is_empty())?;
    let integrity = package
        .integrity
        .as_deref()
        .filter(|integrity| !integrity.is_empty())?;
    Some((
        package.name.as_str(),
        package.version.as_str(),
        source,
        integrity,
    ))
}

fn index_prior_published_at_from_lockfile(
    prior: &lpm_lockfile::Lockfile,
) -> HashMap<PublishTimeIdentity<'_>, &str> {
    let mut times = HashMap::with_capacity(prior.packages.len() + prior.workspace_packages.len());
    for package in prior
        .packages
        .iter()
        .chain(prior.workspace_packages.values())
    {
        if let (Some(identity), Some(published_at)) = (
            publish_time_identity(package),
            package.registry_published_at.as_deref(),
        ) {
            times.entry(identity).or_insert(published_at);
        }
    }
    times
}

#[cfg(test)]
fn index_prior_published_at(
    prior_packages: &[lpm_lockfile::LockedPackage],
) -> HashMap<PublishTimeIdentity<'_>, &str> {
    let mut times = HashMap::with_capacity(prior_packages.len());
    for package in prior_packages {
        if let (Some(identity), Some(published_at)) = (
            publish_time_identity(package),
            package.registry_published_at.as_deref(),
        ) {
            times.entry(identity).or_insert(published_at);
        }
    }
    times
}

#[cfg(test)]
fn normalize_locked_publish_time(
    package: &mut lpm_lockfile::LockedPackage,
    record_publish_times: bool,
    prior_published_at: &HashMap<PublishTimeIdentity<'_>, &str>,
) {
    normalize_locked_publish_time_with_workspace_fallback(
        package,
        record_publish_times,
        prior_published_at,
        || None,
    );
}

#[allow(clippy::type_complexity)]
fn normalize_locked_publish_time_with_workspace_fallback<'a>(
    package: &mut lpm_lockfile::LockedPackage,
    record_publish_times: bool,
    prior_published_at: &HashMap<PublishTimeIdentity<'_>, &str>,
    workspace_fallback: impl FnOnce() -> Option<&'a workspace_lockfile::WorkspacePublishTimeMap>,
) {
    let identity = publish_time_identity(package);
    let direct_prior = if prior_published_at.is_empty() {
        None
    } else {
        identity.and_then(|id| prior_published_at.get(&id).copied())
    };
    let lookup_workspace_fallback = || -> Option<String> {
        let (n, v, s, i) = identity?;
        let map = workspace_fallback()?;
        if map.is_empty() {
            return None;
        }
        map.get(&(n.to_string(), v.to_string(), s.to_string(), i.to_string()))
            .cloned()
    };
    if record_publish_times || package.name.starts_with("@lpm.dev/") {
        if package.registry_published_at.is_none() {
            if let Some(ts) = direct_prior {
                package.registry_published_at = Some(ts.to_string());
            } else if let Some(ts) = lookup_workspace_fallback() {
                package.registry_published_at = Some(ts);
            }
        }
    } else if let Some(ts) = direct_prior {
        package.registry_published_at = Some(ts.to_string());
    } else {
        package.registry_published_at = lookup_workspace_fallback();
    }
}

#[cfg(test)]
mod unpacked_size_preservation_tests {
    use super::*;

    fn registry_package(unpacked_size: Option<u64>) -> lpm_lockfile::LockedPackage {
        lpm_lockfile::LockedPackage {
            name: "stable-artifact".to_string(),
            version: "1.2.3".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some("sha512-stable".to_string()),
            unpacked_size: unpacked_size.and_then(std::num::NonZeroU64::new),
            tarball: Some(
                "https://registry.npmjs.org/stable-artifact/-/stable-artifact-1.2.3.tgz"
                    .to_string(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn prior_unpacked_size_is_preserved_for_the_same_registry_artifact() {
        let prior = registry_package(Some(4096));
        let prior_unpacked_sizes = index_prior_unpacked_sizes(std::slice::from_ref(&prior));
        let mut current = registry_package(None);

        preserve_prior_unpacked_size(&mut current, &prior_unpacked_sizes);

        assert_eq!(
            current.unpacked_size.map(std::num::NonZeroU64::get),
            Some(4096)
        );
    }

    #[test]
    fn current_unpacked_size_wins_over_the_prior_hint() {
        let prior = registry_package(Some(4096));
        let prior_unpacked_sizes = index_prior_unpacked_sizes(std::slice::from_ref(&prior));
        let mut current = registry_package(Some(8192));

        preserve_prior_unpacked_size(&mut current, &prior_unpacked_sizes);

        assert_eq!(
            current.unpacked_size.map(std::num::NonZeroU64::get),
            Some(8192)
        );
    }

    #[test]
    fn prior_unpacked_size_is_not_preserved_when_artifact_identity_changes() {
        for mutate in [
            |package: &mut lpm_lockfile::LockedPackage| {
                package.integrity = Some("sha512-different".to_string());
            },
            |package: &mut lpm_lockfile::LockedPackage| {
                package.source = Some("registry+https://registry.example.test".to_string());
            },
            |package: &mut lpm_lockfile::LockedPackage| {
                package.tarball = Some("https://registry.example.test/different.tgz".to_string());
            },
        ] {
            let prior = registry_package(Some(4096));
            let prior_unpacked_sizes = index_prior_unpacked_sizes(std::slice::from_ref(&prior));
            let mut current = registry_package(None);
            mutate(&mut current);

            preserve_prior_unpacked_size(&mut current, &prior_unpacked_sizes);

            assert_eq!(current.unpacked_size, None);
        }
    }

    #[test]
    fn a_lockfile_does_not_depend_on_cached_publish_times() {
        let prior_empty = HashMap::new();
        let mut ordinary = registry_package(None);
        ordinary.registry_published_at = Some("2025-01-01T00:00:00.000Z".to_string());
        normalize_locked_publish_time(&mut ordinary, false, &prior_empty);
        assert_eq!(ordinary.registry_published_at, None);

        // When a policy requires publish times, the fetched timestamp is kept.
        let mut policy_row = registry_package(None);
        policy_row.registry_published_at = Some("2025-01-01T00:00:00.000Z".to_string());
        normalize_locked_publish_time(&mut policy_row, true, &prior_empty);
        assert_eq!(
            policy_row.registry_published_at.as_deref(),
            Some("2025-01-01T00:00:00.000Z")
        );

        // When the prior lockfile row already recorded a timestamp for the same
        // artifact identity, an ordinary install preserves it.
        let mut prior = registry_package(None);
        prior.registry_published_at = Some("2024-06-01T00:00:00.000Z".to_string());
        let prior_times = index_prior_published_at(std::slice::from_ref(&prior));
        let mut preserved = registry_package(None);
        preserved.registry_published_at = Some("2025-01-01T00:00:00.000Z".to_string());
        normalize_locked_publish_time(&mut preserved, false, &prior_times);
        assert_eq!(
            preserved.registry_published_at.as_deref(),
            Some("2024-06-01T00:00:00.000Z")
        );
    }
}

/// What this install's fetches found for packages the replayed lockfile
/// already holds, by package key.
#[derive(Clone, Copy)]
struct FetchWritebacks<'a> {
    /// The URL to lock for a package whose locked one no longer serves it,
    /// or `None` to lock none: the URL that served it has a query.
    tarball_urls: &'a HashMap<String, Option<String>>,
    proven_pins: &'a HashMap<String, ProvenPin>,
    /// Verified integrity hashes for rows that started with `integrity: None`
    /// in `lpm.lock` and were repaired on a mutable install.
    repaired_integrities: &'a HashMap<String, String>,
    /// How many locked URLs have a query or a fragment, which the lockfile
    /// no longer keeps.
    unrecordable_tarball_hints: u64,
}

fn rewrite_fast_path_lockfile_if_needed(
    mut lockfile: Arc<lpm_lockfile::Lockfile>,
    lockfile_path: &Path,
    current_lockfile_patches: &lpm_lockfile::LockfilePatches,
    current_importer_snapshot: &lpm_lockfile::ImporterSnapshot,
    fetched: FetchWritebacks<'_>,
    obsolete_binary_lockfile: bool,
    json_output: bool,
) -> Result<(Arc<lpm_lockfile::Lockfile>, Option<u128>), LpmError> {
    // The workspace commit labels the union from all of its rows; one
    // importer's projection can't take a version the union can't.
    let lockfile_version = if workspace_lockfile::active() {
        lockfile.metadata.lockfile_version
    } else {
        lockfile.upgradable_version()
    };
    let reasons = FastPathLockfileRewriteReasons {
        tarball_url_change_count: fetched.tarball_urls.len(),
        unrecordable_hint_count: fetched.unrecordable_tarball_hints,
        proven_pin_count: fetched.proven_pins.len(),
        repaired_integrity_count: fetched.repaired_integrities.len(),
        importer_snapshot_changed: lockfile.importers.get(".") != Some(current_importer_snapshot),
        patch_records_changed: lockfile.patches != *current_lockfile_patches,
        schema_version_changed: lockfile_version > lockfile.metadata.lockfile_version,
        conflict_repaired: workspace_lockfile::has_standalone_repaired(lockfile_path),
    };

    if !reasons.requires_write() {
        if obsolete_binary_lockfile {
            lpm_lockfile::remove_obsolete_binary_lockfile(lockfile_path)
                .map_err(|error| LpmError::Lockfile(error.to_string()))?;
            emit_obsolete_binary_lockfile_notice(json_output);
        }
        return Ok((lockfile, None));
    }

    if workspace_lockfile::active() {
        let root_resolutions = lockfile.root_resolutions.clone();
        lockfile = workspace_lockfile::read_full_shared(lockfile_path).map_err(|error| {
            LpmError::Lockfile(format!(
                "failed to materialize workspace lockfile projection for writeback: {error}"
            ))
        })?;
        Arc::make_mut(&mut lockfile).root_resolutions = root_resolutions;
    }

    let mut recorded_sha512_count = 0;
    let mut repaired_integrity_count = 0;
    let mut url_changes = TarballUrlChanges::default();
    if reasons.importer_snapshot_changed
        || reasons.patch_records_changed
        || reasons.schema_version_changed
        || !fetched.tarball_urls.is_empty()
        || fetched.unrecordable_tarball_hints > 0
        || !fetched.proven_pins.is_empty()
        || !fetched.repaired_integrities.is_empty()
    {
        let lockfile = Arc::make_mut(&mut lockfile);
        if reasons.importer_snapshot_changed
            || reasons.patch_records_changed
            || reasons.schema_version_changed
        {
            lockfile
                .set_lockfile_version(lockfile_version)
                .map_err(|error| LpmError::Lockfile(error.to_string()))?;
            lockfile.patches = current_lockfile_patches.clone();
            lockfile
                .importers
                .insert(".".to_string(), current_importer_snapshot.clone());
        }
        url_changes = patch_fresh_tarball_urls(lockfile, fetched.tarball_urls);
        recorded_sha512_count = record_proven_pins(lockfile, fetched.proven_pins);
        repaired_integrity_count =
            record_repaired_integrities(lockfile, fetched.repaired_integrities);
    }
    let write_ms = write_lockfile_and_measure(&lockfile, lockfile_path, "rewrite")?;
    if !json_output {
        for notice in fast_path_lockfile_rewrite_notices(
            url_changes,
            recorded_sha512_count,
            repaired_integrity_count,
        ) {
            output::info(&notice);
        }
    }
    if obsolete_binary_lockfile {
        emit_obsolete_binary_lockfile_notice(json_output);
    }
    Ok((lockfile, Some(write_ms)))
}

#[derive(Clone, Copy)]
struct FastPathLockfileRewriteReasons {
    tarball_url_change_count: usize,
    unrecordable_hint_count: u64,
    proven_pin_count: usize,
    repaired_integrity_count: usize,
    importer_snapshot_changed: bool,
    patch_records_changed: bool,
    schema_version_changed: bool,
    conflict_repaired: bool,
}

impl FastPathLockfileRewriteReasons {
    fn requires_write(self) -> bool {
        self.tarball_url_change_count > 0
            || self.unrecordable_hint_count > 0
            || self.proven_pin_count > 0
            || self.repaired_integrity_count > 0
            || self.importer_snapshot_changed
            || self.patch_records_changed
            || self.schema_version_changed
            || self.conflict_repaired
    }
}

/// The served URLs that aren't the ones their packages are locked with:
/// what a replay writes back and reports. A replay sets a locked URL aside
/// when it won't use it as given, for a package from a registry an
/// `.npmrc` names for example, and then downloads from the same URL once
/// the registry names it again; that isn't a change.
///
/// A workspace replay holds no package rows, so they are read from the
/// lockfile it replays.
fn refreshed_tarball_urls(
    lockfile: &lpm_lockfile::Lockfile,
    lockfile_path: &Path,
    served: &HashMap<String, String>,
) -> Result<HashMap<String, Option<String>>, LpmError> {
    if served.is_empty() {
        return Ok(HashMap::new());
    }
    if !workspace_lockfile::active() {
        return Ok(urls_other_than_locked(lockfile.packages.iter(), served));
    }
    workspace_lockfile::with_package_rows(lockfile_path, |_, rows| {
        urls_other_than_locked(rows.iter().copied(), served)
    })
    .map_err(|error| {
        LpmError::Lockfile(format!(
            "failed to read workspace lockfile packages for writeback: {error}"
        ))
    })
}

pub(super) fn urls_other_than_locked<'a>(
    rows: impl Iterator<Item = &'a lpm_lockfile::LockedPackage>,
    served: &HashMap<String, String>,
) -> HashMap<String, Option<String>> {
    rows.filter(|package| records_tarball_url(package))
        .filter_map(|package| {
            let (key, url) = served.get_key_value(&locked_package_key(package))?;
            let kept = lpm_lockfile::is_recordable_tarball_hint(url).then_some(url.as_str());
            (package.tarball.as_deref() != kept).then(|| (key.clone(), kept.map(str::to_owned)))
        })
        .collect()
}

/// Whether the lockfile keeps the URL that serves `package`: it does for
/// a package from a registry, and for one whose row names no source.
fn records_tarball_url(package: &lpm_lockfile::LockedPackage) -> bool {
    matches!(
        package.source_kind(),
        Some(Ok(lpm_lockfile::Source::Registry { .. })) | None
    )
}

/// How a rewrite changed the lockfile's tarball URLs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TarballUrlChanges {
    refreshed: usize,
    removed: usize,
}

/// Locks the URLs `fresh_urls` names, drops those it maps to `None`, and
/// drops every other locked URL a lockfile no longer keeps.
fn patch_fresh_tarball_urls(
    lockfile: &mut lpm_lockfile::Lockfile,
    fresh_urls: &HashMap<String, Option<String>>,
) -> TarballUrlChanges {
    let mut changes = TarballUrlChanges::default();
    for package in &mut lockfile.packages {
        let fresh = records_tarball_url(package)
            .then(|| fresh_urls.get(&locked_package_key(package)))
            .flatten();
        match fresh {
            Some(Some(url)) => {
                if package.tarball.as_ref() != Some(url) {
                    package.tarball = Some(url.clone());
                    changes.refreshed += 1;
                }
            }
            Some(None) => {
                if package.tarball.take().is_some() {
                    changes.removed += 1;
                }
            }
            None => {
                if package
                    .tarball
                    .as_deref()
                    .is_some_and(|url| !lpm_lockfile::is_recordable_tarball_hint(url))
                {
                    package.tarball = None;
                    changes.removed += 1;
                }
            }
        }
    }
    changes
}

/// Gives each package the lockfile pins by a proven integrity the sha512
/// of the same bytes, and says how many packages it changed, however many
/// rows each has. A row that shares a key with a fetched package but is
/// pinned by another integrity keeps it: no bytes were checked against
/// that one. So does a signed row, whose signature covers its integrity.
pub(super) fn record_proven_pins(
    lockfile: &mut lpm_lockfile::Lockfile,
    proven_pins: &HashMap<String, ProvenPin>,
) -> usize {
    if proven_pins.is_empty() {
        return 0;
    }
    let mut recorded = HashSet::new();
    for package in &mut lockfile.packages {
        if !package.registry_signatures.is_empty() {
            continue;
        }
        let proven = match package.integrity.as_deref() {
            Some(pin) if !names_stored_object(pin) => proven_pins
                .get_key_value(&locked_package_key(package))
                .filter(|(_, proven)| proven.pin == pin),
            _ => None,
        };
        if let Some((key, proven)) = proven {
            package.integrity = Some(proven.sha512.clone());
            recorded.insert(key);
        }
    }
    recorded.len()
}

/// Fills in missing `integrity` fields on lockfile rows whose integrity was
/// hydrated or verified during a mutable fast-path install. Only rows that
/// started with `integrity: None` are updated.
fn record_repaired_integrities(
    lockfile: &mut lpm_lockfile::Lockfile,
    repaired_integrities: &HashMap<String, String>,
) -> usize {
    if repaired_integrities.is_empty() {
        return 0;
    }
    let mut repaired = HashSet::new();
    for package in &mut lockfile.packages {
        if package.integrity.is_some() {
            continue;
        }
        let key = locked_package_key(package);
        if let Some(sri) = repaired_integrities.get(&key) {
            package.integrity = Some(sri.clone());
            repaired.insert(key);
        }
    }
    repaired.len()
}

/// The source a replay gives a locked package that records none.
pub(super) const DEFAULT_REGISTRY_SOURCE: &str = "registry+https://registry.npmjs.org";

/// `package`'s key as [`install_pkg_key`] gives it for the install package
/// a replay makes of it, which reads a missing source as the npm registry.
fn locked_package_key(package: &lpm_lockfile::LockedPackage) -> String {
    let source = package.source.as_deref().unwrap_or(DEFAULT_REGISTRY_SOURCE);
    let mut key =
        String::with_capacity(package.name.len() + 1 + package.version.len() + 1 + source.len());
    key.push_str(&package.name);
    key.push('\x00');
    key.push_str(&package.version);
    key.push('\x00');
    key.push_str(source);
    key
}

fn write_lockfile_and_measure(
    lockfile: &lpm_lockfile::Lockfile,
    lockfile_path: &Path,
    verb: &str,
) -> Result<u128, LpmError> {
    let lockfile_write_start = Instant::now();
    if workspace_lockfile::stage(lockfile) {
        return Ok(lockfile_write_start.elapsed().as_millis());
    }
    crate::install_recovery::mark_mutation_started();
    lockfile
        .write_all(lockfile_path)
        .map_err(|e| LpmError::Lockfile(format!("failed to {verb} lockfile: {e}")))?;
    workspace_lockfile::clear_standalone_repaired();
    Ok(lockfile_write_start.elapsed().as_millis())
}

/// What a fast-path rewrite tells the user: `recorded_sha512_count` is how
/// many packages [`record_proven_pins`] changed.
fn fast_path_lockfile_rewrite_notices(
    url_changes: TarballUrlChanges,
    recorded_sha512_count: usize,
    repaired_integrity_count: usize,
) -> Vec<String> {
    let mut notices = Vec::new();
    if url_changes.refreshed > 0 {
        notices.push(format!(
            "Refreshed {} stale tarball URL(s) in lockfile",
            url_changes.refreshed,
        ));
    }
    if url_changes.removed > 0 {
        notices.push(format!(
            "Removed {} tarball URL(s) from lockfile: a URL with a query or a fragment isn't kept",
            url_changes.removed,
        ));
    }
    if recorded_sha512_count > 0 {
        notices.push(format!(
            "Recorded the sha512 integrity of {recorded_sha512_count} package(s) in lockfile"
        ));
    }
    if repaired_integrity_count > 0 {
        notices.push(format!(
            "Repaired missing integrity hash for {repaired_integrity_count} package(s) in {}",
            lpm_lockfile::LOCKFILE_NAME,
        ));
    }
    notices
}

fn emit_obsolete_binary_lockfile_notice(json_output: bool) {
    if !json_output {
        output::info("Removed lpm.lockb, which LPM CLI no longer uses");
    }
}

pub(super) struct EmptyDependencyInstallInput<'a> {
    pub(super) project_dir: &'a Path,
    pub(super) lpm_root: &'a lpm_common::LpmRoot,
    pub(super) store_version: lpm_store::StoreVersion,
    pub(super) policy_extension_configs: &'a [policy_extensions::PolicyExtensionConfig],
    pub(super) cleanup_catalogs_in_pipeline: bool,
    pub(super) json_output: bool,
    pub(super) start: Instant,
    pub(super) timing_detail_mode: TimingDetailMode,
    pub(super) setup_install_state_ms: u128,
    pub(super) setup_route_table_ms: u128,
    pub(super) emit_timing: bool,
    pub(super) target_set: Option<&'a [String]>,
    pub(super) emit_install_report: bool,
    pub(super) force_security_floor: bool,
    pub(super) override_set: &'a OverrideSet,
    pub(super) linker_mode: lpm_linker::LinkerMode,
    pub(super) object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    pub(super) security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    pub(super) dependency_engine_policy: &'a crate::engine_check::DependencyEnginePolicy,
    pub(super) current_importer_snapshot: &'a lpm_lockfile::ImporterSnapshot,
    pub(super) current_lockfile_patches: &'a lpm_lockfile::LockfilePatches,
    pub(super) unused_patches: &'a [String],
    pub(super) warnings: &'a [String],
    pub(super) project_name: Option<&'a str>,
    pub(super) own_workspace_peers: &'a OwnWorkspacePeers,
    pub(super) omit_policy: InstallOmitPolicy,
    pub(super) release_age_policy_key: Option<&'a str>,
    pub(super) security_verification_key: Option<&'a str>,
    pub(super) resolution_mode: lpm_resolver::ResolutionMode,
}

pub(super) async fn run_empty_dependency_install_phase(
    input: EmptyDependencyInstallInput<'_>,
) -> Result<bool, LpmError> {
    let EmptyDependencyInstallInput {
        project_dir,
        lpm_root,
        store_version,
        policy_extension_configs,
        cleanup_catalogs_in_pipeline,
        json_output,
        start,
        timing_detail_mode,
        setup_install_state_ms,
        setup_route_table_ms,
        emit_timing,
        target_set,
        emit_install_report,
        force_security_floor,
        override_set,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        dependency_engine_policy,
        current_importer_snapshot,
        current_lockfile_patches,
        unused_patches,
        warnings,
        project_name,
        own_workspace_peers,
        omit_policy,
        release_age_policy_key,
        security_verification_key,
        resolution_mode,
    } = input;

    if cleanup_catalogs_in_pipeline {
        cleanup_unused_catalogs_after_install(project_dir)?;
    }
    let policy_extension_stats =
        run_policy_extensions(policy_extension_configs, project_dir, &[], json_output).await?;
    let link_start = Instant::now();
    if store_version.uses_virtual_store() {
        let store = lpm_store::v2::Store::from_lpm_root_for_version_with_object_integrity_policy(
            lpm_root,
            store_version,
            object_integrity_policy,
        );
        let layout = crate::linker_config::ProjectLayout::for_project(linker_mode, project_dir)
            .map_err(LpmError::Config)?;
        let base_plan =
            lpm_linker::v2::link_v2_prepare(project_dir, Vec::new(), &store, linker_mode)?;
        let plan = crate::linker_config::configure_link_plan_for_project(
            project_dir,
            layout,
            base_plan,
            &store,
            true,
        )?;
        let is_shared = plan.is_shared_workspace_store;
        crate::install_recovery::mark_mutation_started();
        lpm_linker::v2::link_packages_v2_with_plan(project_dir, plan, &store, project_name)?;
        crate::linker_config::reconcile_shared_workspace_store_if_standalone(
            project_dir,
            is_shared,
        )?;
    } else {
        crate::install_recovery::mark_mutation_started();
        match linker_mode {
            lpm_linker::LinkerMode::Isolated => {
                lpm_linker::link_packages(project_dir, &[], false, project_name)?;
            }
            lpm_linker::LinkerMode::Linked | lpm_linker::LinkerMode::Hoisted => {
                lpm_linker::link_packages_hoisted(project_dir, &[], false, project_name)?;
            }
        }
    }
    let workspace_links = link_workspace_members(project_dir, &[], own_workspace_peers)?;
    workspace_links.report(project_name, project_dir, json_output);
    if workspace_links.linked > 0 && emit_install_report && !json_output {
        output::info_line(crate::install_ui::terminal_line!(
            "Linked {} workspace member(s)",
            install_ui::bold(&workspace_links.linked.to_string())
        ));
    }
    let link_ms = link_start.elapsed().as_millis();
    let elapsed = start.elapsed();
    let total_ms = elapsed.as_millis();
    if emit_install_report && json_output {
        let mut json = serde_json::json!({
            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
            "success": true,
            "no_dependencies": true,
            "duration_ms": total_ms as u64,
            "counts": InstallCountSemantics::default().to_json(),
            "timing": {
                "resolve_ms": 0u128,
                "fetch_ms": 0u128,
                "link_ms": link_ms,
                "total_ms": total_ms,
                "waterfall": {
                    "setup_ms": total_ms,
                    "resolve_ms": 0u128,
                    "materialization_wait_ms": 0u128,
                    "commit_wait_ms": 0u128,
                    "post_resolve_work_ms": 0u128,
                    "pre_fetch_ms": 0u128,
                    "fetch_ms": 0u128,
                    "pre_link_ms": 0u128,
                    "link_ms": link_ms,
                    "link_await_ms": 0u128,
                    "link_finalize_ms": link_ms,
                    "tail_ms": 0u128,
                    "total_ms": total_ms,
                },
            },
            "warnings": warnings,
            "peer_conflicts": [],
            "peer_issues": peer_issues_json_value(&[], &[]),
            "security": {
                "policy_extensions": policy_extension_stats.to_json(),
            },
        });
        json["timing"]["policy_extensions"] = policy_extension_stats.to_json();
        if timing_detail_mode.enabled() {
            json["timing"]["detail"] = setup_only_timing_detail_json(
                timing_detail_mode,
                total_ms,
                setup_install_state_ms,
                setup_route_table_ms,
            );
        }
        attach_target_timing_semantics(&mut json["timing"]);
        if !emit_timing && let Some(obj) = json.as_object_mut() {
            obj.remove("timing");
        }
        if let Some(targets) = target_set {
            json["target_set"] =
                serde_json::Value::Array(targets.iter().map(|s| serde_json::json!(s)).collect());
        }
        if !unused_patches.is_empty() {
            json["unused_patches"] = serde_json::json!(unused_patches);
        }
        crate::security_floor::attach_security_posture(&mut json, force_security_floor);
        report_capture::emit_install_json(&json);
    } else if emit_install_report {
        output::success("No dependencies to install");
    }

    if override_set.is_empty()
        && overrides_state::read_state(project_dir).is_some()
        && let Err(e) = overrides_state::delete_state(project_dir)
    {
        tracing::warn!("failed to delete stale overrides-state.json: {e}");
    }
    let wrote_lockfile = materialize_empty_install_artifacts(
        project_dir,
        current_importer_snapshot,
        current_lockfile_patches,
    )?;
    // An install that left something out never records the project as up to
    // date, so the next default install links what it omitted.
    if omit_policy.is_default() {
        if let Err(error) = crate::build_state::write_empty_build_state(project_dir) {
            tracing::warn!(
                path = %project_dir.display(),
                "failed to write empty build-state.json on zero-dependency install: {error}"
            );
        }
        write_post_install_hash_with_proof(
            project_dir,
            linker_mode,
            object_integrity_policy,
            security_analysis_policy,
            dependency_engine_policy,
            release_age_policy_key,
            security_verification_key,
            None,
        );
        crate::install_state::remove_omit_install_state(project_dir);
    } else if !super::workspace::withhold_install_record(project_dir) {
        crate::install_state::record_omit_install_state(
            project_dir,
            omit_policy,
            linker_mode,
            object_integrity_policy,
            security_analysis_policy,
            resolution_mode,
            security_verification_key,
        );
    }
    Ok(wrote_lockfile)
}

pub(super) struct LockfileDriftInput<'a> {
    pub(super) project_dir: &'a Path,
    pub(super) lockfile_path: &'a Path,
    pub(super) pkg: &'a lpm_workspace::PackageJson,
    pub(super) override_set: &'a OverrideSet,
    pub(super) overrides_match_lockfile: Option<bool>,
}

/// How the current overrides compare with the ones `lpm.lock` was resolved
/// with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OverrideDrift {
    Unchanged,
    /// The lockfile's importer record names other overrides.
    Lockfile,
    /// The lockfile has no importer record, and the last install's override
    /// fingerprint differs from the current one.
    LocalFingerprint {
        recorded: String,
    },
    /// The lockfile has no importer record, and no install recorded one.
    Unrecorded,
}

impl OverrideDrift {
    pub(super) fn changed(&self) -> bool {
        *self != Self::Unchanged
    }

    fn offline_detail(&self, override_set: &OverrideSet) -> String {
        match self {
            Self::Unchanged => unreachable!("offline reports only changed overrides"),
            Self::Lockfile => {
                "the overrides in package.json differ from the ones lpm.lock was resolved with"
                    .to_string()
            }
            Self::LocalFingerprint { recorded } => format!(
                "lpm.lock does not record its overrides, and the last install's override fingerprint {recorded} differs from the current {}",
                override_set.fingerprint()
            ),
            Self::Unrecorded => {
                "lpm.lock does not record the overrides it was resolved with".to_string()
            }
        }
    }
}

pub(super) struct LockfileDriftState {
    pub(super) prior_overrides_state: Option<overrides_state::OverridesState>,
    pub(super) override_drift: OverrideDrift,
    pub(super) prior_patch_state: Option<patch_state::PatchState>,
    pub(super) pre_install_direct_versions: HashMap<String, String>,
}

pub(super) fn prepare_lockfile_drift_state(input: LockfileDriftInput<'_>) -> LockfileDriftState {
    let LockfileDriftInput {
        project_dir,
        lockfile_path,
        pkg,
        override_set,
        overrides_match_lockfile,
    } = input;

    let prior_overrides_state = overrides_state::read_state(project_dir);
    let override_drift = match overrides_match_lockfile {
        Some(true) => OverrideDrift::Unchanged,
        Some(false) => OverrideDrift::Lockfile,
        // Lockfiles written before importer records name no overrides; the
        // last install's local fingerprint is the only evidence left.
        None => match prior_overrides_state.as_ref() {
            Some(state) if state.fingerprint == override_set.fingerprint() => {
                OverrideDrift::Unchanged
            }
            Some(state) => OverrideDrift::LocalFingerprint {
                recorded: state.fingerprint.clone(),
            },
            None if override_set.is_empty() => OverrideDrift::Unchanged,
            None => OverrideDrift::Unrecorded,
        },
    };
    if override_drift.changed() {
        tracing::debug!(
            "overrides differ from the lockfile's ({override_drift:?}) - \
             invalidating lockfile fast path"
        );
    }

    let pre_install_direct_versions = if workspace_lockfile::exists(lockfile_path) {
        workspace_lockfile::with_package_rows(lockfile_path, |lockfile, packages| {
            collect_locked_direct_versions_from_rows(pkg, &lockfile, packages)
        })
        .ok()
        .unwrap_or_default()
    } else {
        HashMap::new()
    };

    LockfileDriftState {
        prior_overrides_state,
        override_drift,
        prior_patch_state: patch_state::read_state(project_dir),
        pre_install_direct_versions,
    }
}

pub(super) struct OfflineInstallInput<'a> {
    pub(super) client: &'a RegistryClient,
    pub(super) project_dir: &'a Path,
    pub(super) deps: &'a HashMap<String, String>,
    pub(super) lockfile_deps: &'a HashMap<String, String>,
    pub(super) pkg: &'a lpm_workspace::PackageJson,
    pub(super) lockfile_path: &'a Path,
    pub(super) catalog_resolutions: CatalogResolutions<'a>,
    pub(super) gate_stats: &'a GateStats,
    pub(super) override_set: &'a OverrideSet,
    pub(super) package_extensions: &'a lpm_resolver::PackageExtensionSet,
    pub(super) override_drift: &'a OverrideDrift,
    pub(super) current_patches: &'a HashMap<String, PatchedDependencyEntry>,
    pub(super) current_lockfile_patches: &'a lpm_lockfile::LockfilePatches,
    pub(super) allow_unused_patches: bool,
    pub(super) auto_install_peers: bool,
    pub(super) strict_peer_dependencies: bool,
    pub(super) block_exotic_subdeps: bool,
    pub(super) all_workspace_members: &'a [WorkspaceMemberLink],
    pub(super) omit_policy: InstallOmitPolicy,
    pub(super) root_optional_dependency_names: &'a HashSet<String>,
    pub(super) production_dependency_names: &'a HashSet<String>,
    pub(super) required_member_sources: &'a HashSet<String>,
    pub(super) store_version: lpm_store::StoreVersion,
    pub(super) object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    pub(super) security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    pub(super) lpm_root: &'a lpm_common::LpmRoot,
    pub(super) json_output: bool,
    pub(super) verify_registry_signatures: bool,
    pub(super) registry_signature_timings:
        Option<Arc<crate::registry_signatures::RegistrySignatureTimings>>,
    pub(super) arc_client: &'a Arc<RegistryClient>,
    pub(super) route_table: &'a RouteTable,
    pub(super) npm_firewall_mode: crate::npm_firewall_config::NpmFirewallMode,
    pub(super) npm_firewall_lookup_mode: NpmFirewallLookupMode,
    pub(super) npm_firewall_policy_profile: lpm_registry::client::NpmFirewallPolicyProfile,
    pub(super) socket_firewall: super::socket_firewall::SocketFirewall,
    pub(super) npm_firewall_bypass: &'a crate::firewall_bypass::FirewallBypassRules,
    pub(super) policy_extension_configs: &'a [policy_extensions::PolicyExtensionConfig],
    pub(super) workspace_member_deps: &'a mut Vec<WorkspaceMemberLink>,
    pub(super) own_workspace_peers: &'a OwnWorkspacePeers,
    pub(super) v2_workspace_root_pre_resolve: &'a V2WorkspaceRootPreResolveResult,
    pub(super) member_copies: &'a ExpectedMemberCopies,
    pub(super) start: Instant,
    pub(super) linker_mode: lpm_linker::LinkerMode,
    pub(super) force: bool,
    pub(super) script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    pub(super) global_config: &'a lpm_cli_config::GlobalConfig,
    pub(super) auto_build: bool,
    pub(super) no_sandbox: bool,
    pub(super) strict_sandbox: bool,
    pub(super) emit_timing: bool,
    pub(super) strict_integrity: bool,
    pub(super) compatibility_bin_names: &'a [String],
    pub(super) dependency_engine_policy: &'a crate::engine_check::DependencyEnginePolicy,
    pub(super) emit_install_report: bool,
    pub(super) current_importer_snapshot: &'a lpm_lockfile::ImporterSnapshot,
    pub(super) resolution_mode: lpm_resolver::ResolutionMode,
    pub(super) firewall_bypass_report: Option<&'a super::FirewallBypassReport>,
    pub(super) before_cutoff_nanos: Option<i128>,
    pub(super) skip_node_modules_mutation: bool,
    pub(super) resolver_policy: &'a lpm_resolver::ResolverPolicy,
    pub(super) security_verification_key: Option<&'a str>,
}

pub(super) async fn run_offline_install_phase(
    input: OfflineInstallInput<'_>,
) -> Result<(), LpmError> {
    let OfflineInstallInput {
        client,
        project_dir,
        deps,
        lockfile_deps,
        pkg,
        lockfile_path,
        catalog_resolutions,
        gate_stats,
        override_set,
        package_extensions,
        override_drift,
        current_patches,
        current_lockfile_patches,
        allow_unused_patches,
        auto_install_peers,
        strict_peer_dependencies,
        block_exotic_subdeps,
        all_workspace_members,
        omit_policy,
        root_optional_dependency_names,
        production_dependency_names,
        required_member_sources,
        store_version,
        object_integrity_policy,
        security_analysis_policy,
        lpm_root,
        json_output,
        verify_registry_signatures,
        registry_signature_timings,
        arc_client,
        route_table,
        npm_firewall_mode,
        socket_firewall,
        npm_firewall_lookup_mode,
        npm_firewall_policy_profile,
        npm_firewall_bypass,
        policy_extension_configs,
        workspace_member_deps,
        own_workspace_peers,
        v2_workspace_root_pre_resolve,
        member_copies,
        start,
        linker_mode,
        force,
        script_policy_override,
        global_config,
        auto_build,
        no_sandbox,
        strict_sandbox,
        emit_timing,
        strict_integrity,
        compatibility_bin_names,
        dependency_engine_policy,
        emit_install_report,
        current_importer_snapshot,
        resolution_mode,
        firewall_bypass_report,
        before_cutoff_nanos,
        skip_node_modules_mutation,
        resolver_policy,
        security_verification_key,
    } = input;

    if override_drift.changed() {
        return Err(LpmError::Lockfile(format!(
            "{}: {}. Run `lpm install` online to re-resolve{}.",
            offline_subject(),
            override_drift.offline_detail(override_set),
            then_retry_offline(),
        )));
    }

    let offline_lockfile =
        workspace_lockfile::read_full_shared(lockfile_path).map_err(|error| {
            LpmError::Lockfile(format!(
                "{} could not load the lockfile: {error}. Run `lpm install` online to repair it{}.",
                offline_subject(),
                then_retry_offline(),
            ))
        })?;
    if offline_lockfile.metadata.lockfile_version
        < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
    {
        if offline_lockfile.metadata.resolved_with.as_deref()
            == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        {
            return Err(LpmError::Lockfile(format!(
                "{} cannot replay this lockfile because it was converted by `lpm migrate` and isn't finalized yet. Run `lpm install --no-frozen-lockfile` online once and commit lpm.lock{}.",
                offline_subject(),
                then_retry_offline(),
            )));
        }
        return Err(LpmError::Lockfile(format!(
            "{} cannot safely replay lockfile v{} because it has no exact package-instance graph. Run `lpm install` online once to upgrade to v{}{}.",
            offline_subject(),
            offline_lockfile.metadata.lockfile_version,
            lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES,
            then_retry_offline(),
        )));
    }

    let refresh = super::replay::refresh_replay();
    if let Some(refresh) = refresh.as_ref()
        && !refresh.record_unchanged(project_dir)
    {
        // An install recorded the project anew since the refresh read its
        // record; its copies are its own.
        refresh.stop(super::replay::ReplayStop::InstallRunning);
        return Err(LpmError::Lockfile(
            "the project was installed again while its copies were being refreshed".into(),
        ));
    }
    let copy_record = member_copies.check_at(lockfile_path);
    if !copy_record.is_empty() {
        if let Some(refresh) = refresh.as_ref() {
            refresh.stop(
                if refresh
                    .member_names
                    .iter()
                    .any(|name| copy_record.links(name))
                {
                    super::replay::ReplayStop::LockfileLinksMember
                } else {
                    super::replay::ReplayStop::LockfileOutOfDate
                },
            );
        }
        return Err(copy_record.offline_error());
    }
    // Offline replay cannot fresh-resolve, so it trusts lockfile-local source entries.
    let fast = try_lockfile_fast_path_with_optional_roots(TryLockfileFastPathInput {
        lockfile_path,
        deps: lockfile_deps,
        optional_root_names: root_optional_dependency_names,
        catalog_resolutions,
        workspace: None,
        route_table,
        client,
        gate_stats,
        accept_unsafe_sources: true,
        allow_cold_unverified_empty_tarball: true,
        overrides: Some(override_set),
        auto_install_peers,
        store_context: Some((lpm_root, store_version)),
        linked_member_dirs: &|| super::workspace::project_linked_member_dirs(project_dir),
    })
    .ok_or_else(|| {
        LpmError::Lockfile(format!(
            "{} could not load the lockfile. Possible causes: (1) lpm.lock is \
             missing — run `lpm install` online first; (2) lpm.lock is corrupted — \
             delete it and re-run online; (3) a root dependency in package.json is \
             absent from the lockfile (e.g., declared but never installed online). \
             Run `lpm install` online to reconcile.",
            offline_subject(),
        ))
    })?;
    if let Some(member) =
        member_required_but_locked_optional(&fast.packages, required_member_sources)
    {
        return Err(stale_member_optionality_error(member));
    }
    enforce_block_exotic_subdeps_on_install_packages(
        &fast.packages,
        project_dir,
        all_workspace_members,
        block_exotic_subdeps,
    )?;
    enforce_before_cutoff_on_install_packages(&fast.packages, before_cutoff_nanos)?;
    let withheld_record = (!fast.linked_member_copies.is_empty()).then(|| {
        super::workspace::report_linked_member_copies(&fast.linked_member_copies, json_output);
        super::workspace::WithheldInstallRecord::new(project_dir)
    });
    if store_version.uses_virtual_store() {
        warn_missing_link_folders(
            &missing_link_folders(&fast.packages, project_dir),
            json_output,
        );
    }
    if store_version.uses_virtual_store() {
        let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
            .ok()
            .flatten();
        let members = super::workspace::workspace_member_index(workspace.as_ref())?;
        let copies = copies_missing_member_edges(
            &fast.packages,
            project_dir,
            members.members(),
            &fast.local_source_specs,
        );
        if !copies.is_empty() {
            return Err(LpmError::Lockfile(format!(
                "--offline: lpm.lock doesn't link the workspace members the copied {} {} {} from {} own store {}, as store v1 writes it. Run `lpm install` online to record {}, then retry --offline.",
                if copies.len() == 1 {
                    "folder"
                } else {
                    "folders"
                },
                copies.join(", "),
                if copies.len() == 1 { "needs" } else { "need" },
                if copies.len() == 1 { "its" } else { "their" },
                if copies.len() == 1 {
                    "entry"
                } else {
                    "entries"
                },
                if copies.len() == 1 {
                    "the link"
                } else {
                    "the links"
                },
            )));
        }
    }

    if lockfile_needs_peer_state_repair(&fast.lockfile, auto_install_peers) {
        return Err(LpmError::Lockfile(format!(
            "{} cannot use a pre-R2.5 lockfile under \
             `lpm.autoInstallPeers = true`: the lockfile may be missing \
             ambient-peer-install state. Run \
             `lpm install` (online) once to re-derive and upgrade the \
             lockfile to v2{}. To bypass this check \
             and accept warn-only peer semantics, set \
             `lpm.autoInstallPeers = false` in package.json.",
            offline_subject(),
            then_retry_offline(),
        )));
    }
    if lockfile_needs_dependency_engine_repair(&fast.lockfile) {
        return Err(LpmError::Lockfile(format!(
            "{} cannot use lockfile v{} because it predates dependency engine metadata. Run `lpm install` online once to upgrade to v{}{}.",
            offline_subject(),
            fast.lockfile.metadata.lockfile_version,
            lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES,
            then_retry_offline(),
        )));
    }
    if let Some(locked_importer) = fast
        .lockfile
        .importers
        .get(".")
        .filter(|snapshot| importer_snapshot_is_authoritative(snapshot))
    {
        let current_root_providers = current_importer_snapshot
            .workspace_root_peer_providers_fingerprint
            .as_deref();
        let locked_root_providers = locked_importer
            .workspace_root_peer_providers_fingerprint
            .as_deref();
        if current_root_providers != locked_root_providers {
            return Err(LpmError::Lockfile(format!(
                "{}: workspace root peer-provider state differs from this importer's lockfile. Run `lpm install --recursive` online to reconcile the workspace{}.",
                offline_subject(),
                then_retry_offline(),
            )));
        }
        if locked_importer != current_importer_snapshot {
            if locked_importer.resolution_mode != current_importer_snapshot.resolution_mode {
                return Err(LpmError::Lockfile(format!(
                    "{}: effective resolution-mode (`{}`) differs from this importer's lockfile (`{}`). Run `lpm install` online to reconcile{}.",
                    offline_subject(),
                    current_importer_snapshot
                        .resolution_mode
                        .as_deref()
                        .unwrap_or("highest"),
                    locked_importer
                        .resolution_mode
                        .as_deref()
                        .unwrap_or("highest"),
                    then_retry_offline(),
                )));
            }
            return Err(LpmError::Lockfile(format!(
                "{}: package.json differs from this importer's lockfile. Run `lpm install` online to reconcile the manifest{}.",
                offline_subject(),
                then_retry_offline(),
            )));
        }
    }

    if skip_node_modules_mutation {
        return Ok(());
    }

    let ambient_peer_installs = fast.lockfile.ambient_peer_installs.clone();
    let mut locked = fast.packages;
    let mut omitted_patch_targets = registered_patch_targets(
        current_patches,
        locked
            .iter()
            .chain(v2_workspace_root_pre_resolve.install_pkgs.iter()),
        Some(current_lockfile_patches),
        false,
    )?;
    // The workspace members join the locked graph before the omit filters, as
    // online: a member reached only as another's peer is reachable through the
    // edge wiring adds.
    let member_keys = v2_workspace_root_pre_resolve
        .install_pkgs
        .iter()
        .map(install_pkg_key)
        .collect::<HashSet<_>>();
    let filtered_v2_source_deps = if !member_keys.is_empty() {
        filter_v2_source_deps_for_locked_replay(
            &locked,
            &v2_workspace_root_pre_resolve.source_deps,
            override_set.has_removals(),
        )
    } else {
        None
    };
    locked.extend(v2_workspace_root_pre_resolve.install_pkgs.iter().cloned());
    dedupe_install_packages_by_identity(&mut locked)?;
    if !member_keys.is_empty() {
        apply_post_resolve_directory_link_fixup_with_overrides(
            &mut locked,
            filtered_v2_source_deps
                .as_ref()
                .unwrap_or(&v2_workspace_root_pre_resolve.source_deps),
            (!override_set.is_empty()).then_some(override_set),
            &[],
            None,
        )?;
    }
    filter_omitted_packages(
        &mut locked,
        omit_policy,
        OmittedRoots {
            production: production_dependency_names,
            optional: root_optional_dependency_names,
        },
        &ambient_peer_installs,
    );
    if !store_version.uses_virtual_store() {
        leave_out_missing_optional_link_folders(&mut locked, project_dir)?;
    }
    if strict_integrity {
        enforce_registry_integrity_policy(&locked, true, json_output)?;
    }
    for package in &locked {
        if package.integrity.is_none() && install_package_is_registry_source(package) {
            return Err(LpmError::Lockfile(format!(
                "--offline: {} has no integrity hash for {}@{}. Run `lpm install` online to \
                 repair {} before running an offline install.",
                lpm_lockfile::LOCKFILE_NAME,
                package.name,
                package.version,
                lpm_lockfile::LOCKFILE_NAME,
            )));
        }
    }
    let _platform_skipped = filter_platform_packages_for_install_with_force(
        &mut locked,
        &ambient_peer_installs,
        force,
        json_output,
    )?;
    filter_dependency_engine_packages_for_install(
        &mut locked,
        dependency_engine_policy,
        &ambient_peer_installs,
    )?;
    if resolver_policy.trust_policy().is_no_downgrade() {
        let trust_candidates: Vec<crate::trust_policy_config::TrustPolicyCandidate> = locked
            .iter()
            .map(|p| crate::trust_policy_config::TrustPolicyCandidate {
                name: p.name.clone(),
                version: p.version.clone(),
                source: p.source.clone(),
                published_at: p.registry_published_at.clone(),
                is_lpm: p.is_lpm,
            })
            .collect();
        crate::trust_policy_config::enforce_trust_policy_on_candidates(
            Arc::clone(arc_client),
            route_table,
            &trust_candidates,
            resolver_policy,
            true,
        )
        .await?;
    }
    if !json_output {
        output::info_line(crate::install_ui::terminal_line!(
            "Offline: using lockfile ({} packages)",
            install_ui::bold(&locked.len().to_string())
        ));
    }

    let store =
        PackageStore::from_root_with_security_analysis_policy(lpm_root, security_analysis_policy);
    let requested_v2_mode = store_version.uses_virtual_store();
    let package_import_method = {
        let global_cfg = lpm_cli_config::GlobalConfig::load_checked()?;
        crate::linker_config::resolve_effective_package_import_method(
            project_dir,
            &global_cfg,
            None,
        )?
    };
    let store_v2 = requested_v2_mode.then(|| {
        lpm_store::v2::Store::from_lpm_root_for_version_with_policies(
            lpm_root,
            store_version,
            object_integrity_policy,
            security_analysis_policy,
        )
        .with_package_import_method(package_import_method)
    });
    let checked_pins = store_v2
        .as_ref()
        .map(|store_v2| checked_pins_in_store(&locked, store_v2))
        .unwrap_or_default();
    let manifest_tarball_fragments =
        super::locked_integrity::collect_manifest_tarball_fragments(lockfile_deps);
    if !manifest_tarball_fragments.is_empty() {
        for p in &locked {
            let Ok(lpm_lockfile::Source::Tarball { url }) = p.source_kind() else {
                continue;
            };
            let Some(fragments) = manifest_tarball_fragments.get(&url) else {
                continue;
            };
            let key = install_pkg_key(p);
            let stored_sri = checked_pins
                .get(&key)
                .map(String::as_str)
                .or(p.integrity.as_deref());
            let Some(locked_str) = p.integrity.as_deref() else {
                return Err(LpmError::Lockfile(format!(
                    "--offline: tarball dependency {}@{} has no recorded integrity in {}. Run `lpm install` online to reconcile.",
                    p.name,
                    p.version,
                    lpm_lockfile::LOCKFILE_NAME,
                )));
            };
            let locked_sri = lpm_common::Sri::parse(locked_str)?;
            for declared in fragments {
                let declared_sri = lpm_common::Sri::parse(declared)?;
                match lpm_common::compare_sri(declared, locked_str) {
                    lpm_common::SriComparison::Disagree => {
                        return Err(LpmError::Lockfile(format!(
                            "--offline: tarball dependency {}@{} integrity `{declared}` in package.json disagrees with {} (`{locked_str}`). Run `lpm install` online to reconcile.",
                            p.name,
                            p.version,
                            lpm_lockfile::LOCKFILE_NAME,
                        )));
                    }
                    lpm_common::SriComparison::Agree
                        if locked_sri.strongest_digests_contained_in(&declared_sri) => {}
                    _ => {
                        let verified_in_store = stored_sri.is_some_and(|sri| {
                            lpm_common::Sri::parse(sri).is_ok_and(|stored_parsed| {
                                stored_parsed.strongest_digests_contained_in(&declared_sri)
                            }) || store_v2.as_ref().is_some_and(|v2| {
                                v2.checked_pin(&p.name, &p.version, declared).as_deref()
                                    == Some(sri)
                            })
                        });
                        if !verified_in_store {
                            return Err(LpmError::Lockfile(format!(
                                "--offline: tarball dependency {}@{} declares integrity `{declared}` which is not verified for the cached archive in the local store. Run `lpm install` online to verify it before retrying --offline.",
                                p.name, p.version,
                            )));
                        }
                    }
                }
            }
        }
    }
    let mut stored_pins = Vec::with_capacity(checked_pins.len());
    let keyed = !member_keys.is_empty() || !checked_pins.is_empty();
    let mut to_check: Vec<(usize, Option<&String>)> = Vec::with_capacity(locked.len());
    for (index, p) in locked.iter().enumerate() {
        let key = keyed.then(|| install_pkg_key(p));
        // A copied member's object is made from its folder when it links.
        if key.as_ref().is_some_and(|key| member_keys.contains(key)) {
            continue;
        }
        let stored = key.as_ref().and_then(|key| checked_pins.get(key));
        if let Some(stored) = stored {
            stored_pins.push((index, stored));
        }
        to_check.push((index, stored));
    }
    let (missing, unverified_identities): (Vec<String>, Vec<String>) = if let Some(store_v2_ref) =
        store_v2.as_ref()
    {
        // Deduplicate SRIs before parallel object validation so peer-context
        // instances sharing an SRI never validate/migrate/remove the same
        // object directory concurrently.
        let mut unique_sris: Vec<String> = Vec::new();
        let mut sri_to_idx: HashMap<String, usize> = HashMap::new();
        let mut sri_refs: Vec<(usize, Option<usize>)> = Vec::with_capacity(to_check.len());
        let mut non_sri_indices: Vec<usize> = Vec::new();
        for &(index, stored) in &to_check {
            let p = &locked[index];
            let effective_sri = if let Some(s) = stored {
                Some(s.as_str())
            } else {
                match p.source_kind() {
                    Ok(lpm_lockfile::Source::Link { .. })
                    | Ok(lpm_lockfile::Source::Directory { .. }) => {
                        non_sri_indices.push(index);
                        None
                    }
                    _ => p.integrity.as_deref(),
                }
            };
            if let Some(sri) = effective_sri {
                let slot = *sri_to_idx.entry(sri.to_owned()).or_insert_with(|| {
                    let id = unique_sris.len();
                    unique_sris.push(sri.to_owned());
                    id
                });
                sri_refs.push((index, Some(slot)));
            } else if !matches!(
                p.source_kind(),
                Ok(lpm_lockfile::Source::Link { .. }) | Ok(lpm_lockfile::Source::Directory { .. })
            ) {
                sri_refs.push((index, None));
            }
        }
        let store_v2_bg = store_v2_ref.clone();
        let unique_identities: Vec<Option<lpm_store::v2::WarmManifestIdentity>> =
            tokio::task::spawn_blocking(move || {
                let batch = store_v2_bg
                    .reusable_object_validation_batch_with_expected_lookups(unique_sris.len());
                let validate = |sri: &String| {
                    store_v2_bg
                        .reusable_object_with_timings_in_batch(sri, &batch)
                        .ok()
                        .and_then(|(object, _)| object.map(|obj| obj.warm_manifest_identity()))
                };
                if unique_sris.len() >= 64 {
                    let workers = lpm_common::resources::effective_cpu_count()
                        .clamp(1, 8)
                        .min(unique_sris.len());
                    let next_idx = std::sync::atomic::AtomicUsize::new(0);
                    let out: Vec<std::sync::Mutex<Option<lpm_store::v2::WarmManifestIdentity>>> =
                        (0..unique_sris.len())
                            .map(|_| std::sync::Mutex::new(None))
                            .collect();
                    std::thread::scope(|scope| {
                        let run_worker = || loop {
                            let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if idx >= unique_sris.len() {
                                break;
                            }
                            if let Some(identity) = validate(&unique_sris[idx])
                                && let Ok(mut guard) = out[idx].lock()
                            {
                                *guard = Some(identity);
                            }
                        };
                        for _ in 1..workers {
                            let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
                        }
                        run_worker();
                    });
                    out.into_iter()
                        .map(|m| m.into_inner().unwrap_or(None))
                        .collect()
                } else {
                    unique_sris.iter().map(validate).collect()
                }
            })
            .await
            .map_err(|e| LpmError::Store(format!("offline store validation task failed: {e}")))?;

        let mut missing_list = Vec::new();
        let mut unverified_list = Vec::new();
        for (index, slot) in sri_refs {
            let p = &locked[index];
            match slot.and_then(|id| unique_identities[id].as_ref()) {
                None => {
                    missing_list.push(format!("{}@{}", p.name, p.version));
                }
                Some(identity) if !identity.matches_requested_identity(&p.name, &p.version) => {
                    unverified_list.push(format!("{}@{}", p.name, p.version));
                }
                Some(_) => {}
            }
        }
        for index in non_sri_indices {
            let p = &locked[index];
            let in_store = match p.source_kind() {
                Ok(lpm_lockfile::Source::Link { .. }) => true,
                Ok(lpm_lockfile::Source::Directory { .. }) => {
                    p.store_has_source_aware(&store, project_dir)
                }
                _ => false,
            };
            if !in_store {
                missing_list.push(format!("{}@{}", p.name, p.version));
            }
        }
        (missing_list, unverified_list)
    } else {
        let missing_list = to_check
            .iter()
            .filter_map(|&(index, _)| {
                let p = &locked[index];
                // Source-aware lookup prevents registry cache hits from satisfying local/tarball entries.
                let in_store = p.store_has_for_install_layout(&store, None, project_dir);
                (!in_store).then(|| format!("{}@{}", p.name, p.version))
            })
            .collect();
        (missing_list, Vec::new())
    };
    if !unverified_identities.is_empty() {
        return Err(LpmError::StoreObjectIdentityUnverified(format!(
            "{}: {} package(s) in the global store are not verified for the lockfile package identity: {}",
            offline_subject(),
            unverified_identities.len(),
            unverified_identities[..unverified_identities.len().min(5)].join(", ")
        )));
    }
    if !missing.is_empty() {
        return Err(LpmError::NotFound(format!(
            "{}: {} package(s) not in the global store under the integrity lpm.lock pins: {}",
            offline_subject(),
            missing.len(),
            missing[..missing.len().min(5)].join(", ")
        )));
    }

    let replayed_member_links = if store_version.uses_virtual_store() {
        Vec::new()
    } else {
        let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
            .ok()
            .flatten();
        let members = super::workspace::workspace_member_index(workspace.as_ref())?;
        replayed_root_symlink_member_links(
            project_dir,
            &locked,
            members.members(),
            auto_install_peers,
            block_exotic_subdeps,
        )?
    };
    merge_workspace_member_links(
        workspace_member_deps,
        v2_workspace_root_pre_resolve
            .additional_workspace_links
            .iter()
            .cloned()
            .chain(replayed_member_links),
    );
    if omit_policy.optional {
        filter_optional_workspace_member_links(workspace_member_deps);
    }
    enforce_required_workspace_member_engines(workspace_member_deps, dependency_engine_policy)?;
    if !strict_integrity {
        enforce_registry_integrity_policy(&locked, false, json_output)?;
    }
    if verify_registry_signatures {
        enforce_registry_signature_policy(
            Arc::clone(arc_client),
            route_table,
            &mut locked,
            json_output,
            false,
            registry_signature_timings,
        )
        .await?;
    }
    if matches!(npm_firewall_mode, NpmFirewallMode::Enforce) {
        super::firewall::refuse_unrecognized_npm_tarballs(&locked)?;
    }
    let npm_firewall_stats = run_npm_firewall_preflight(NpmFirewallPreflightRequest {
        mode: npm_firewall_mode,
        lookup_mode: npm_firewall_lookup_mode,
        policy_profile: npm_firewall_policy_profile,
        bypass: npm_firewall_bypass,
        client: arc_client,
        route_table,
        packages: &locked,
        offline: true,
        force: false,
        json_output,
        firewall_bypass_report,
        released_bypasses: None,
    })
    .await?;
    if let Some(report) = firewall_bypass_report {
        report.record(&npm_firewall_stats);
    }
    if socket_firewall.is_on()
        && super::socket_firewall::checks_any(&locked, route_table, arc_client.as_ref())
    {
        socket_firewall.announce(json_output);
    }
    let socket_releases = if socket_firewall.is_active() {
        super::socket_firewall::socket_packages(&locked, route_table, arc_client.as_ref())?
    } else {
        Vec::new()
    };
    let socket_verdicts = super::socket_firewall::check(socket_firewall, socket_releases, true)
        .await
        .report(json_output)?;
    let policy_extension_stats =
        run_policy_extensions(policy_extension_configs, project_dir, &locked, json_output).await?;
    retain_omitted_patch_targets(&mut omitted_patch_targets, locked.iter());
    // The checks above read each package's pin as the lockfile and its
    // signature spell it. Linking finds the object by what it is stored
    // under.
    for (index, stored) in stored_pins {
        locked[index].integrity = Some(stored.clone());
    }
    let linked = run_link_and_finish(
        client,
        project_dir,
        deps,
        pkg,
        locked,
        0,
        0,
        true,
        npm_firewall_stats,
        socket_verdicts,
        policy_extension_stats,
        json_output,
        start,
        linker_mode,
        force,
        workspace_member_deps,
        own_workspace_peers,
        current_lockfile_patches,
        &omitted_patch_targets,
        allow_unused_patches,
        script_policy_override,
        lpm_root,
        global_config,
        object_integrity_policy,
        security_analysis_policy,
        auto_build,
        no_sandbox,
        strict_sandbox,
        emit_timing,
        compatibility_bin_names,
        store_version,
        emit_install_report,
        strict_peer_dependencies,
        package_extensions,
        override_set,
        &fast.lockfile.removed_peers,
        fast.lockfile.metadata.lockfile_version
            >= MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE,
        route_table,
    )
    .await;
    if linked.is_ok() {
        if !workspace_lockfile::active()
            && let Some((orig_path, repaired_lf)) = workspace_lockfile::take_standalone_repaired()
            && lpm_lockfile::file_has_git_conflict_markers(&orig_path)
        {
            repaired_lf.write_all(&orig_path).map_err(|err| {
                LpmError::Lockfile(format!(
                    "failed to write repaired lockfile {}: {err}",
                    orig_path.display()
                ))
            })?;
        }
        if withheld_record.is_some() || super::workspace::withhold_install_record(project_dir) {
            // A withheld replay leaves no earlier record claiming the tree
            // is current.
            let _ = std::fs::remove_file(project_dir.join(".lpm").join("install-hash"));
            crate::install_state::remove_omit_install_state(project_dir);
        } else if omit_policy.is_default() {
            if let Some(refresh) = refresh.as_ref() {
                // Recorded with the settings the replay used, while the install
                // lock it holds keeps any other install out.
                refresh
                    .planned
                    .record_again(project_dir, dependency_engine_policy)
                    .map_err(LpmError::Io)?;
            } else {
                // Offline replay does not run online release-age enforcement,
                // so record only the resolution mode without claiming strict
                // release-age validation succeeded.
                let offline_mode_key =
                    crate::install_state::resolution_mode_freshness_key(resolution_mode);
                write_post_install_hash_with_proof(
                    project_dir,
                    linker_mode,
                    object_integrity_policy,
                    security_analysis_policy,
                    dependency_engine_policy,
                    offline_mode_key.as_deref(),
                    None,
                    None,
                );
            }
            crate::install_state::remove_omit_install_state(project_dir);
        } else {
            crate::install_state::record_omit_install_state(
                project_dir,
                omit_policy,
                linker_mode,
                object_integrity_policy,
                security_analysis_policy,
                resolution_mode,
                security_verification_key,
            );
        }
    }
    linked
}

pub(super) fn catalog_protocol_error_to_lpm(
    error: lpm_workspace::CatalogProtocolError,
) -> LpmError {
    match error {
        lpm_workspace::CatalogProtocolError::RecursiveDefinition {
            dependency,
            catalog,
            specifier,
        } => LpmError::CatalogEntryInvalidRecursiveDefinition {
            dependency,
            catalog,
            specifier,
        },
        missing @ (lpm_workspace::CatalogProtocolError::CatalogNotFound { .. }
        | lpm_workspace::CatalogProtocolError::EntryNotFound { .. }) => {
            LpmError::Workspace(format!("catalog resolution failed: {missing}"))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalOverrideTarget {
    pub(super) source: lpm_resolver::OverrideSource,
    pub(super) selector_key: String,
    pub(super) selector: Option<lpm_resolver::OverrideSelector>,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) dir: PathBuf,
    pub(super) is_link: bool,
    pub(super) from_yaml: bool,
    pub(super) dependencies: Vec<(String, String, bool)>,
    pub(super) peer_dependencies: Vec<(String, String, bool)>,
}

pub(super) type OverrideCatalogResolution<'a> = (
    Cow<'a, HashMap<String, String>>,
    Vec<lpm_workspace::CatalogProtocolResolution>,
    Vec<LocalOverrideTarget>,
);

pub(super) struct OverrideResolutionInput<'a> {
    pub(super) package: &'a lpm_workspace::PackageJson,
    /// The `package.json` of the workspace `package` belongs to, whose
    /// catalogs, overrides and resolutions apply to it.
    pub(super) workspace_root: Option<&'a lpm_workspace::PackageJson>,
    /// The discovered workspace when available, used to resolve `workspace:`
    /// override targets against workspace members.
    pub(super) workspace: Option<&'a lpm_workspace::Workspace>,
    /// The directory of `package`, used as the containment root for local
    /// `link:`/`file:` overrides declared directly on `package`.
    pub(super) project_dir: Option<&'a Path>,
    pub(super) catalog_resolutions: &'a mut Vec<lpm_workspace::CatalogProtocolResolution>,
}

pub(super) struct OverrideResolutionState<'a> {
    pub(super) lpm_overrides: HashMap<String, String>,
    pub(super) overrides: Cow<'a, HashMap<String, String>>,
    pub(super) resolutions: Cow<'a, HashMap<String, String>>,
    pub(super) pnpm_overrides: Cow<'a, HashMap<String, String>>,
    pub(super) override_catalogs: &'a HashMap<String, HashMap<String, String>>,
    pub(super) override_catalog_resolutions: Vec<lpm_workspace::CatalogProtocolResolution>,
    pub(super) dependency_catalog_resolution_count: usize,
    pub(super) override_set: OverrideSet,
    pub(super) package_extensions: Arc<lpm_resolver::PackageExtensionSet>,
    pub(super) local_override_targets: Vec<LocalOverrideTarget>,
    pub(super) unsupported_warnings: Vec<String>,
}

/// Every catalog resolution an install compares with the lockfile's catalog
/// snapshot, as [`current_catalog_resolutions`] computes them.
pub(super) struct CurrentCatalogResolutions {
    all: Vec<lpm_workspace::CatalogProtocolResolution>,
    dependency_count: usize,
    package_extensions_fingerprint: Option<String>,
    pnpm_overrides: BTreeMap<String, String>,
}

impl CurrentCatalogResolutions {
    pub(super) fn as_resolutions(&self) -> CatalogResolutions<'_> {
        CatalogResolutions::new(&self.all, self.dependency_count)
    }

    pub(super) fn package_extensions_fingerprint(&self) -> Option<&str> {
        self.package_extensions_fingerprint.as_deref()
    }

    pub(super) fn pnpm_overrides(&self) -> &BTreeMap<String, String> {
        &self.pnpm_overrides
    }
}

/// Resolves each `catalog:` spec in `deps` as an install of `package` does,
/// and returns every catalog resolution the install compares with the
/// lockfile's catalog snapshot, its overrides' and resolutions' included.
/// `None` when a reference doesn't resolve; the install reports why.
pub(super) fn current_catalog_resolutions(
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    workspace: Option<&lpm_workspace::Workspace>,
    project_dir: Option<&Path>,
    deps: &mut Cow<'_, HashMap<String, String>>,
) -> Option<CurrentCatalogResolutions> {
    let catalogs = workspace_root.map_or(&package.catalogs, |root| &root.catalogs);
    let mut catalog_resolutions =
        if !catalogs.is_empty() && deps.values().any(|spec| spec.starts_with("catalog:")) {
            lpm_workspace::resolve_catalog_protocol(deps.to_mut(), catalogs).ok()?
        } else {
            Vec::new()
        };
    let (dependency_count, package_extensions_fingerprint, pnpm_overrides) = {
        let state = prepare_override_resolution_state_with_warnings(
            OverrideResolutionInput {
                package,
                workspace_root,
                workspace,
                project_dir,
                catalog_resolutions: &mut catalog_resolutions,
            },
            false,
        )
        .ok()?;
        (
            state.dependency_catalog_resolution_count,
            state.package_extensions.fingerprint().map(str::to_owned),
            state
                .pnpm_overrides
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    };
    Some(CurrentCatalogResolutions {
        all: catalog_resolutions,
        dependency_count,
        package_extensions_fingerprint,
        pnpm_overrides,
    })
}

fn strip_expanded_workspace_or_local_proto(spec: &str) -> Option<&str> {
    spec.strip_prefix("workspace:")
        .or_else(|| spec.strip_prefix("local-override:"))
}

fn is_unsupported_pnpm_override_protocol_for_context(
    value: &str,
    allow_expanded_workspace: bool,
) -> bool {
    let t = value.trim();
    t.starts_with("link:")
        || t.starts_with("file:")
        || t.starts_with("portal:")
        || t.starts_with("patch:")
        || strip_expanded_workspace_or_local_proto(t).is_some_and(|rest| {
            !allow_expanded_workspace || lpm_resolver::NpmVersion::parse(rest.trim()).is_err()
        })
        || lpm_resolver::ranges::parse_npm_alias(t)
            .and_then(|alias| {
                strip_expanded_workspace_or_local_proto(alias.range.trim()).map(str::to_owned)
            })
            .is_some_and(|rest| {
                !allow_expanded_workspace || lpm_resolver::NpmVersion::parse(rest.trim()).is_err()
            })
}

pub fn filter_unsupported_pnpm_overrides_for_context(
    overrides: &HashMap<String, String>,
    emit_warnings: bool,
    allow_expanded_workspace: bool,
) -> Option<HashMap<String, String>> {
    if !overrides
        .values()
        .any(|v| is_unsupported_pnpm_override_protocol_for_context(v, allow_expanded_workspace))
    {
        return None;
    }
    let mut kept = HashMap::with_capacity(overrides.len());
    let mut skipped: Vec<(&str, &str)> = Vec::new();
    for (k, v) in overrides {
        let t = v.trim();
        if is_unsupported_pnpm_override_protocol_for_context(t, allow_expanded_workspace) {
            skipped.push((k.as_str(), t));
        } else {
            kept.insert(k.clone(), v.clone());
        }
    }
    if emit_warnings {
        skipped.sort_unstable();
        static WARNED: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
            std::sync::OnceLock::new();
        let to_warn: Vec<(String, &'static str)> = {
            let mut seen = WARNED
                .get_or_init(Default::default)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            skipped
                .into_iter()
                .filter_map(|(k, v)| {
                    let proto = if v.starts_with("link:") {
                        "link:"
                    } else if v.starts_with("file:") {
                        "file:"
                    } else if v.starts_with("portal:") {
                        "portal:"
                    } else if v.starts_with("patch:") {
                        "patch:"
                    } else {
                        "workspace:"
                    };
                    let dedup_key = format!("{k}\0{proto}");
                    if seen.insert(dedup_key) {
                        Some((lpm_common::sanitize_terminal_inline(k).into_owned(), proto))
                    } else {
                        None
                    }
                })
                .collect()
        };
        for (safe_key, proto) in to_warn {
            output::warn(&format!(
                "ignoring unsupported pnpm override protocol `{proto}` for '{safe_key}'"
            ));
        }
    }
    Some(kept)
}

fn is_unsupported_yarn_resolution_protocol_for_context(
    value: &str,
    allow_expanded_workspace: bool,
) -> bool {
    let t = value.trim();
    t.starts_with("patch:")
        || t.starts_with("link:")
        || t.starts_with("file:")
        || t.starts_with("portal:")
        || strip_expanded_workspace_or_local_proto(t).is_some_and(|rest| {
            !allow_expanded_workspace || lpm_resolver::NpmVersion::parse(rest.trim()).is_err()
        })
        || lpm_resolver::ranges::parse_npm_alias(t)
            .and_then(|alias| {
                strip_expanded_workspace_or_local_proto(alias.range.trim()).map(str::to_owned)
            })
            .is_some_and(|rest| {
                !allow_expanded_workspace || lpm_resolver::NpmVersion::parse(rest.trim()).is_err()
            })
}

/// Filter Yarn-only resolution protocols (`patch:`, `link:`, `portal:`,
/// `workspace:`) out of a `resolutions` map so LPM can parse the remaining
/// semver / `npm:` entries. Emits a sanitized user-visible warning once per
/// skipped entry when `emit_warnings` is true.
pub fn filter_unsupported_yarn_resolutions(
    resolutions: &HashMap<String, String>,
    emit_warnings: bool,
) -> Option<HashMap<String, String>> {
    filter_unsupported_yarn_resolutions_for_context(resolutions, emit_warnings, true)
}

pub fn filter_unsupported_yarn_resolutions_for_context(
    resolutions: &HashMap<String, String>,
    emit_warnings: bool,
    allow_expanded_workspace: bool,
) -> Option<HashMap<String, String>> {
    if !resolutions
        .values()
        .any(|v| is_unsupported_yarn_resolution_protocol_for_context(v, allow_expanded_workspace))
    {
        return None;
    }
    let mut kept = HashMap::with_capacity(resolutions.len());
    let mut skipped: Vec<(&str, &str)> = Vec::new();
    for (k, v) in resolutions {
        let t = v.trim();
        if is_unsupported_yarn_resolution_protocol_for_context(t, allow_expanded_workspace) {
            skipped.push((k.as_str(), t));
        } else {
            kept.insert(k.clone(), v.clone());
        }
    }
    if emit_warnings {
        skipped.sort_unstable();
        static WARNED: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
            std::sync::OnceLock::new();
        let to_warn: Vec<(String, &'static str)> = {
            let mut seen = WARNED
                .get_or_init(Default::default)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            skipped
                .into_iter()
                .filter_map(|(k, v)| {
                    let proto = if v.starts_with("patch:") {
                        "patch:"
                    } else if v.starts_with("link:") {
                        "link:"
                    } else if v.starts_with("file:") {
                        "file:"
                    } else if v.starts_with("portal:") {
                        "portal:"
                    } else {
                        "workspace:"
                    };
                    let dedup_key = format!("{k}\0{proto}");
                    if seen.insert(dedup_key) {
                        Some((lpm_common::sanitize_terminal_inline(k).into_owned(), proto))
                    } else {
                        None
                    }
                })
                .collect()
        };
        for (safe_key, proto) in to_warn {
            if proto == "patch:" {
                output::warn(&format!(
                    "ignoring unsupported Yarn `patch:` resolution for '{safe_key}'; migrate patches to `lpm.patchedDependencies` to apply them"
                ));
            } else {
                output::warn(&format!(
                    "ignoring unsupported Yarn `{proto}` resolution for '{safe_key}'"
                ));
            }
        }
    }
    Some(kept)
}

struct MemoizedRootOverrideState {
    lpm_overrides: HashMap<String, String>,
    overrides: Option<HashMap<String, String>>,
    resolutions: Option<HashMap<String, String>>,
    pnpm_overrides: Option<HashMap<String, String>>,
    override_catalog_resolutions: Vec<lpm_workspace::CatalogProtocolResolution>,
    override_set: OverrideSet,
    package_extensions: Arc<lpm_resolver::PackageExtensionSet>,
    local_override_targets: Vec<LocalOverrideTarget>,
    unsupported_warnings: Vec<String>,
    warnings_emitted: std::sync::atomic::AtomicBool,
}

struct WorkspaceOverridePackageIndex {
    by_name: HashMap<String, Vec<usize>>,
    by_canonical_dir: std::sync::OnceLock<HashMap<PathBuf, usize>>,
}

impl WorkspaceOverridePackageIndex {
    fn new(workspace: &lpm_workspace::Workspace) -> Self {
        let mut by_name: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(workspace.members.len() + 1);
        if let Some(name) = workspace.root_package.name.as_deref() {
            by_name.entry(name.to_owned()).or_default().push(0);
        }
        for (idx, member) in workspace.members.iter().enumerate() {
            if let Some(name) = member.package.name.as_deref() {
                by_name.entry(name.to_owned()).or_default().push(idx + 1);
            }
        }
        Self {
            by_name,
            by_canonical_dir: std::sync::OnceLock::new(),
        }
    }

    fn package_at(workspace: &lpm_workspace::Workspace, idx: usize) -> &lpm_workspace::PackageJson {
        if idx == 0 {
            &workspace.root_package
        } else {
            &workspace.members[idx - 1].package
        }
    }

    fn at_canonical_dir<'a>(
        &self,
        workspace: &'a lpm_workspace::Workspace,
        canonical_dir: &Path,
    ) -> Option<&'a lpm_workspace::PackageJson> {
        let map = self.by_canonical_dir.get_or_init(|| {
            let mut by_dir = HashMap::with_capacity(workspace.members.len() + 1);
            if let Ok(canon) =
                crate::workspace_discovery_cache::canonicalize_cached(&workspace.root)
            {
                by_dir.insert(canon, 0);
            }
            for (idx, member) in workspace.members.iter().enumerate() {
                if let Ok(canon) =
                    crate::workspace_discovery_cache::canonicalize_cached(&member.path)
                {
                    by_dir.entry(canon).or_insert(idx + 1);
                }
            }
            by_dir
        });
        map.get(canonical_dir)
            .map(|&idx| Self::package_at(workspace, idx))
    }
}

fn package_inherits_root_overrides_and_extensions_only(
    package: &lpm_workspace::PackageJson,
    workspace_root: &lpm_workspace::PackageJson,
) -> bool {
    if std::ptr::eq(package, workspace_root) {
        return true;
    }
    let has_local_lpm = package.lpm.as_ref().is_some_and(|lpm| {
        !lpm.overrides.is_empty()
            || lpm.package_extensions.is_some()
            || lpm.workspace_yaml_package_extensions.is_some()
    });
    !has_local_lpm
        && package.overrides.is_empty()
        && package.resolutions.is_empty()
        && package.pnpm_overrides_map().is_empty()
        && package.pnpm_package_extensions_value().is_none()
        && package.top_level_package_extensions_value().is_none()
}

fn validate_direct_dependency_removals(
    package: &lpm_workspace::PackageJson,
    override_set: &OverrideSet,
) -> Result<(), LpmError> {
    if !override_set.has_removals() {
        return Ok(());
    }
    for (name, spec) in package
        .dependencies
        .iter()
        .chain(package.dev_dependencies.iter())
        .chain(package.optional_dependencies.iter())
    {
        let trimmed = spec.trim();
        if (lpm_resolver::exotic_subdep_kind(trimmed).is_some()
            || trimmed.starts_with("workspace:"))
            && let Some(entry) = override_set.find_unconditional_removal(name, None, None)
        {
            return Err(LpmError::PackageJson(format!(
                "cannot remove direct dependency `{name}` via override `{}` (`\"-\"`); remove it from package.json instead",
                entry.raw_key,
            )));
        }
    }
    Ok(())
}

/// Collect human-readable warnings for unsupported Yarn resolution protocols
/// (`patch:`, `link:`, `file:`, `portal:`, non-expanded `workspace:`) without
/// writing to stderr. Used by `lpm migrate` to report warnings in `--json`
/// output with clean stderr.
pub fn collect_unsupported_yarn_resolution_warnings(
    resolutions: &HashMap<String, String>,
    allow_expanded_workspace: bool,
) -> Vec<String> {
    let mut skipped: Vec<(&str, &str)> = resolutions
        .iter()
        .filter_map(|(k, v)| {
            let t = v.trim();
            is_unsupported_yarn_resolution_protocol_for_context(t, allow_expanded_workspace)
                .then_some((k.as_str(), t))
        })
        .collect();
    if skipped.is_empty() {
        return Vec::new();
    }
    skipped.sort_unstable();
    skipped
        .into_iter()
        .map(|(k, v)| {
            let proto = if v.starts_with("patch:") {
                "patch:"
            } else if v.starts_with("link:") {
                "link:"
            } else if v.starts_with("file:") {
                "file:"
            } else if v.starts_with("portal:") {
                "portal:"
            } else {
                "workspace:"
            };
            let safe_key = lpm_common::sanitize_terminal_inline(k);
            if proto == "patch:" {
                format!(
                    "ignoring unsupported Yarn `patch:` resolution for '{safe_key}'; migrate patches to `lpm.patchedDependencies` to apply them"
                )
            } else {
                format!("ignoring unsupported Yarn `{proto}` resolution for '{safe_key}'")
            }
        })
        .collect()
}

fn collect_unsupported_pnpm_override_warnings(
    overrides: &HashMap<String, String>,
    allow_expanded_workspace: bool,
) -> Vec<String> {
    let mut skipped: Vec<(&str, &str)> = overrides
        .iter()
        .filter_map(|(k, v)| {
            let t = v.trim();
            is_unsupported_pnpm_override_protocol_for_context(t, allow_expanded_workspace)
                .then_some((k.as_str(), t))
        })
        .collect();
    if skipped.is_empty() {
        return Vec::new();
    }
    skipped.sort_unstable();
    skipped
        .into_iter()
        .map(|(k, v)| {
            let proto = if v.starts_with("link:") {
                "link:"
            } else if v.starts_with("file:") {
                "file:"
            } else if v.starts_with("portal:") {
                "portal:"
            } else if v.starts_with("patch:") {
                "patch:"
            } else {
                "workspace:"
            };
            let safe_key = lpm_common::sanitize_terminal_inline(k);
            format!("ignoring unsupported pnpm override protocol `{proto}` for '{safe_key}'")
        })
        .collect()
}

/// Collect human-readable warnings for unsupported Yarn resolutions declared on
/// `package` after expanding any supported local `link:`/`file:`/`workspace:`
/// overrides. Supported local overrides produce zero warnings.
pub fn collect_unsupported_yarn_resolution_warnings_for_manifest(
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    workspace: Option<&lpm_workspace::Workspace>,
    project_dir: &Path,
) -> Vec<String> {
    if package.resolutions.is_empty() {
        return Vec::new();
    }
    let root_manifest = workspace_root.unwrap_or(package);
    let override_catalogs = workspace_root.map_or(&package.catalogs, |root| &root.catalogs);
    let root_base_dir = workspace.map(|ws| ws.root.as_path()).or(Some(project_dir));
    let Ok((expanded_resolutions, _, local_targets)) = resolve_effective_override_map(
        &package.resolutions,
        None,
        root_manifest,
        override_catalogs,
        workspace,
        Some(project_dir),
        root_base_dir,
        None,
        None,
        workspace.is_none(),
        true,
    ) else {
        return collect_unsupported_yarn_resolution_warnings(
            &package.resolutions,
            workspace.is_some(),
        );
    };
    let allow_workspace = workspace.is_some() || !local_targets.is_empty();
    collect_unsupported_yarn_resolution_warnings(expanded_resolutions.as_ref(), allow_workspace)
}

/// Collect human-readable warnings for unsupported Yarn `resolutions` and
/// `pnpm.overrides` declared on `package` (after expanding supported local
/// `link:`/`file:`/`workspace:` overrides).
pub fn collect_unsupported_override_warnings_for_manifest(
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    workspace: Option<&lpm_workspace::Workspace>,
    project_dir: &Path,
) -> Vec<String> {
    let mut warnings = collect_unsupported_yarn_resolution_warnings_for_manifest(
        package,
        workspace_root,
        workspace,
        project_dir,
    );
    let pnpm_overrides = package.pnpm_overrides_map();
    if !pnpm_overrides.is_empty() {
        let root_manifest = workspace_root.unwrap_or(package);
        let override_catalogs = workspace_root.map_or(&package.catalogs, |root| &root.catalogs);
        let root_base_dir = workspace.map(|ws| ws.root.as_path()).or(Some(project_dir));
        let (expanded_pnpm, allow_workspace) = match resolve_effective_override_map(
            pnpm_overrides,
            None,
            root_manifest,
            override_catalogs,
            workspace,
            Some(project_dir),
            root_base_dir,
            None,
            None,
            false,
            true,
        ) {
            Ok((expanded, _, local_targets)) => {
                (expanded, workspace.is_some() || !local_targets.is_empty())
            }
            Err(_) => (Cow::Borrowed(pnpm_overrides), workspace.is_some()),
        };
        warnings.extend(collect_unsupported_pnpm_override_warnings(
            expanded_pnpm.as_ref(),
            allow_workspace,
        ));
    }
    warnings
}

/// Like [`collect_unsupported_override_warnings_for_manifest`], lazily
/// discovering the enclosing workspace ONLY when any `resolutions` or
/// `pnpm.overrides` target references `workspace:`, `catalog:`, or `$`.
pub fn collect_unsupported_override_warnings_for_manifest_with_lazy_workspace(
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    project_dir: &Path,
) -> Vec<String> {
    let needs_workspace = package
        .resolutions
        .values()
        .chain(package.pnpm_overrides_map().values())
        .any(|val| {
            let t = val.trim();
            t.starts_with("workspace:")
                || t.starts_with("catalog:")
                || t.starts_with('$')
                || (t.starts_with("npm:") && t.contains("workspace:"))
        });
    let discovered_ws = if needs_workspace {
        crate::workspace_discovery_cache::discover_workspace(project_dir)
            .ok()
            .flatten()
    } else {
        None
    };
    let effective_root = discovered_ws
        .as_ref()
        .map(|ws| &ws.root_package)
        .or(workspace_root);
    collect_unsupported_override_warnings_for_manifest(
        package,
        effective_root,
        discovered_ws.as_deref(),
        project_dir,
    )
}

#[cfg(test)]
pub(super) fn prepare_override_resolution_state<'a>(
    input: OverrideResolutionInput<'a>,
) -> Result<OverrideResolutionState<'a>, LpmError> {
    prepare_override_resolution_state_with_warnings(input, true)
}

struct EmittedWorkspaceOverrideWarnings(std::sync::Mutex<HashSet<String>>);

fn emit_override_warnings_deduped(
    workspace: Option<&lpm_workspace::Workspace>,
    warnings: &[String],
) {
    if warnings.is_empty() {
        return;
    }
    if let Some(ws) = workspace
        && let Some(active_ws) = crate::workspace_discovery_cache::active_workspace(&ws.root)
        && std::ptr::eq(active_ws.as_ref(), ws)
        && let Ok(emitted) = crate::workspace_discovery_cache::memoized(&active_ws, || {
            Ok::<_, LpmError>(EmittedWorkspaceOverrideWarnings(std::sync::Mutex::new(
                HashSet::new(),
            )))
        })
    {
        let mut seen = emitted
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for warning in warnings {
            if seen.insert(warning.clone()) {
                output::warn(warning);
            }
        }
        return;
    }
    for warning in warnings {
        output::warn(warning);
    }
}

pub(super) fn prepare_override_resolution_state_with_warnings<'a>(
    input: OverrideResolutionInput<'a>,
    emit_warnings: bool,
) -> Result<OverrideResolutionState<'a>, LpmError> {
    if let (Some(ws), Some(root)) = (input.workspace, input.workspace_root)
        && std::ptr::eq(root, &ws.root_package)
        && package_inherits_root_overrides_and_extensions_only(input.package, root)
        && let Some(active_ws) = crate::workspace_discovery_cache::active_workspace(&ws.root)
        && std::ptr::eq(active_ws.as_ref(), ws)
    {
        let dependency_catalog_resolution_count = input.catalog_resolutions.len();
        let memo = crate::workspace_discovery_cache::memoized(&active_ws, || {
            let mut root_catalog_resolutions = Vec::new();
            let state = prepare_override_resolution_state_uncached(
                OverrideResolutionInput {
                    package: &active_ws.root_package,
                    workspace_root: Some(&active_ws.root_package),
                    workspace: Some(active_ws.as_ref()),
                    project_dir: Some(&active_ws.root),
                    catalog_resolutions: &mut root_catalog_resolutions,
                },
                false,
                false,
            )?;
            let overrides = match state.overrides {
                Cow::Borrowed(_) => None,
                Cow::Owned(map) => Some(map),
            };
            let resolutions = match state.resolutions {
                Cow::Borrowed(_) => None,
                Cow::Owned(map) => Some(map),
            };
            let pnpm_overrides = match state.pnpm_overrides {
                Cow::Borrowed(_) => None,
                Cow::Owned(map) => Some(map),
            };
            Ok::<_, LpmError>(MemoizedRootOverrideState {
                lpm_overrides: state.lpm_overrides,
                overrides,
                resolutions,
                pnpm_overrides,
                override_catalog_resolutions: state.override_catalog_resolutions,
                override_set: state.override_set,
                package_extensions: state.package_extensions,
                local_override_targets: state.local_override_targets,
                unsupported_warnings: state.unsupported_warnings,
                warnings_emitted: std::sync::atomic::AtomicBool::new(false),
            })
        })?;
        if emit_warnings
            && !memo.unsupported_warnings.is_empty()
            && !memo
                .warnings_emitted
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            emit_override_warnings_deduped(Some(active_ws.as_ref()), &memo.unsupported_warnings);
        }
        validate_direct_dependency_removals(input.package, &memo.override_set)?;
        if !memo.override_catalog_resolutions.is_empty() {
            extend_catalog_resolutions(
                input.catalog_resolutions,
                memo.override_catalog_resolutions.clone(),
            );
        }
        return Ok(OverrideResolutionState {
            lpm_overrides: memo.lpm_overrides.clone(),
            overrides: match &memo.overrides {
                Some(map) => Cow::Owned(map.clone()),
                None => Cow::Borrowed(&root.overrides),
            },
            resolutions: match &memo.resolutions {
                Some(map) => Cow::Owned(map.clone()),
                None => Cow::Borrowed(&root.resolutions),
            },
            pnpm_overrides: match &memo.pnpm_overrides {
                Some(map) => Cow::Owned(map.clone()),
                None => Cow::Borrowed(root.pnpm_overrides_map()),
            },
            override_catalogs: &root.catalogs,
            override_catalog_resolutions: memo.override_catalog_resolutions.clone(),
            dependency_catalog_resolution_count,
            override_set: memo.override_set.clone(),
            package_extensions: Arc::clone(&memo.package_extensions),
            local_override_targets: memo.local_override_targets.clone(),
            unsupported_warnings: memo.unsupported_warnings.clone(),
        });
    }
    prepare_override_resolution_state_uncached(input, true, emit_warnings)
}

fn prepare_override_resolution_state_uncached<'a>(
    input: OverrideResolutionInput<'a>,
    validate_removals: bool,
    emit_warnings: bool,
) -> Result<OverrideResolutionState<'a>, LpmError> {
    let empty_lpm_overrides = HashMap::new();
    let package_lpm_overrides = input
        .package
        .lpm
        .as_ref()
        .map_or(&empty_lpm_overrides, |lpm| &lpm.overrides);
    let root_lpm_overrides = input
        .workspace_root
        .and_then(|root| root.lpm.as_ref())
        .map(|lpm| &lpm.overrides);
    let dependency_catalog_resolution_count = input.catalog_resolutions.len();
    let root_manifest = input.workspace_root.unwrap_or(input.package);
    let override_catalogs = input
        .workspace_root
        .map_or(&input.package.catalogs, |root| &root.catalogs);
    let root_base_dir = input
        .workspace
        .map(|ws| ws.root.as_path())
        .or(input.project_dir);
    let pkg_base_dir = input.project_dir.or(root_base_dir);
    let pkg_yaml_keys = Some(&input.package.workspace_yaml_override_keys);
    let root_yaml_keys = input
        .workspace_root
        .map(|root| &root.workspace_yaml_override_keys);
    let (lpm_overrides_map, lpm_override_catalog_resolutions, lpm_local_targets) =
        resolve_effective_override_map(
            package_lpm_overrides,
            root_lpm_overrides,
            root_manifest,
            override_catalogs,
            input.workspace,
            pkg_base_dir,
            root_base_dir,
            pkg_yaml_keys,
            root_yaml_keys,
            false,
            false,
        )?;
    let (overrides_map, npm_override_catalog_resolutions, npm_local_targets) =
        resolve_effective_override_map(
            &input.package.overrides,
            input.workspace_root.map(|root| &root.overrides),
            root_manifest,
            override_catalogs,
            input.workspace,
            pkg_base_dir,
            root_base_dir,
            pkg_yaml_keys,
            root_yaml_keys,
            false,
            false,
        )?;
    let (resolutions_map, resolution_catalog_resolutions, resolution_local_targets) =
        resolve_effective_override_map(
            &input.package.resolutions,
            input.workspace_root.map(|root| &root.resolutions),
            root_manifest,
            override_catalogs,
            input.workspace,
            pkg_base_dir,
            root_base_dir,
            None,
            None,
            input.workspace.is_none(),
            true,
        )?;
    let package_pnpm_overrides = input.package.pnpm_overrides_map();
    let root_pnpm_overrides = input
        .workspace_root
        .map(lpm_workspace::PackageJson::pnpm_overrides_map);
    let (pnpm_overrides_map, pnpm_override_catalog_resolutions, pnpm_local_targets) =
        resolve_effective_override_map(
            package_pnpm_overrides,
            root_pnpm_overrides,
            root_manifest,
            override_catalogs,
            input.workspace,
            pkg_base_dir,
            root_base_dir,
            None,
            None,
            false,
            true,
        )?;
    let allow_resolution_workspace =
        input.workspace.is_some() || !resolution_local_targets.is_empty();
    let allow_pnpm_workspace = input.workspace.is_some() || !pnpm_local_targets.is_empty();
    let mut unsupported_warnings = collect_unsupported_yarn_resolution_warnings(
        resolutions_map.as_ref(),
        allow_resolution_workspace,
    );
    unsupported_warnings.extend(collect_unsupported_pnpm_override_warnings(
        pnpm_overrides_map.as_ref(),
        allow_pnpm_workspace,
    ));
    let resolutions_map: Cow<'_, HashMap<String, String>> =
        match filter_unsupported_yarn_resolutions_for_context(
            resolutions_map.as_ref(),
            false,
            allow_resolution_workspace,
        ) {
            Some(filtered) => Cow::Owned(filtered),
            None => resolutions_map,
        };
    let pnpm_overrides_map: Cow<'_, HashMap<String, String>> =
        match filter_unsupported_pnpm_overrides_for_context(
            pnpm_overrides_map.as_ref(),
            false,
            allow_pnpm_workspace,
        ) {
            Some(filtered) => Cow::Owned(filtered),
            None => pnpm_overrides_map,
        };
    if emit_warnings {
        emit_override_warnings_deduped(input.workspace, &unsupported_warnings);
    }
    let effective_resolutions: &HashMap<String, String> = resolutions_map.as_ref();
    let mut override_catalog_resolutions = Vec::new();
    extend_catalog_resolutions(
        &mut override_catalog_resolutions,
        lpm_override_catalog_resolutions,
    );
    extend_catalog_resolutions(
        &mut override_catalog_resolutions,
        npm_override_catalog_resolutions,
    );
    extend_catalog_resolutions(
        &mut override_catalog_resolutions,
        resolution_catalog_resolutions,
    );
    extend_catalog_resolutions(
        &mut override_catalog_resolutions,
        pnpm_override_catalog_resolutions,
    );
    let is_workspace_root = input.workspace_root.is_some_and(|root| {
        std::ptr::eq(input.package, root)
            || input
                .workspace
                .zip(input.project_dir)
                .is_some_and(|(ws, dir)| ws.root == dir)
            || (input.project_dir.is_none()
                && workspace_lockfile::active_importer_key().as_deref() == Some("."))
    });
    let (package_extensions_config, ext_catalog_resolutions) =
        resolve_effective_package_extensions(
            input.package,
            input.workspace_root,
            is_workspace_root,
            override_catalogs,
        )?;
    extend_catalog_resolutions(&mut override_catalog_resolutions, ext_catalog_resolutions);
    extend_catalog_resolutions(
        input.catalog_resolutions,
        override_catalog_resolutions.clone(),
    );

    let override_set = OverrideSet::parse_with_pnpm_overrides(
        lpm_overrides_map.as_ref(),
        overrides_map.as_ref(),
        effective_resolutions,
        pnpm_overrides_map.as_ref(),
    )
    .map_err(|error| {
        let from_yaml = error.key().is_some_and(|key| {
            input.package.workspace_yaml_override_keys.contains(key)
                || input
                    .workspace_root
                    .is_some_and(|root| root.workspace_yaml_override_keys.contains(key))
        });
        if from_yaml {
            LpmError::Workspace(format!("invalid override in pnpm-workspace.yaml: {error}"))
        } else {
            LpmError::PackageJson(format!("invalid override in package.json: {error}"))
        }
    })?;

    // Only keep local targets whose `(source, raw_key)` actually won cross-source
    // normalized selector precedence in `override_set`. This evicts lower-precedence
    // local targets shadowed by higher-precedence semver, `workspace:*`, or local
    // overrides (including npm `a>b` superseding Yarn `a/b`) without string-matching.
    let mut raw_local_targets: BTreeMap<
        (lpm_resolver::OverrideSource, String),
        LocalOverrideTarget,
    > = BTreeMap::new();
    for (source, targets) in [
        (
            lpm_resolver::OverrideSource::PnpmOverrides,
            pnpm_local_targets,
        ),
        (
            lpm_resolver::OverrideSource::Resolutions,
            resolution_local_targets,
        ),
        (lpm_resolver::OverrideSource::Overrides, npm_local_targets),
        (
            lpm_resolver::OverrideSource::LpmOverrides,
            lpm_local_targets,
        ),
    ] {
        for target in targets {
            raw_local_targets.insert((source, target.selector_key.clone()), target);
        }
    }
    let mut local_override_targets: Vec<LocalOverrideTarget> = Vec::new();
    for entry in override_set.entries() {
        let Some(mut target) = raw_local_targets.remove(&(entry.source, entry.raw_key.clone()))
        else {
            continue;
        };
        target.source = entry.source;
        target.selector = Some(entry.selector.clone());
        if let Some(existing) = local_override_targets
            .iter()
            .find(|item| item.name == target.name && item.version == target.version)
        {
            if existing.dir != target.dir {
                return Err(override_target_error(
                    target.from_yaml || existing.from_yaml,
                    format!(
                        "conflicting local overrides `{}` and `{}` both resolve to `{}@{}` from different directories (`{}` vs `{}`); give them distinct versions in package.json",
                        existing.selector_key,
                        target.selector_key,
                        target.name,
                        target.version,
                        existing.dir.display(),
                        target.dir.display(),
                    ),
                ));
            }
            if existing.is_link != target.is_link {
                return Err(override_target_error(
                    target.from_yaml || existing.from_yaml,
                    format!(
                        "conflicting local overrides `{}` and `{}` both resolve to `{}@{}` at `{}` with different protocols (`link:` vs `file:`); use one protocol or distinct versions",
                        existing.selector_key,
                        target.selector_key,
                        target.name,
                        target.version,
                        existing.dir.display(),
                    ),
                ));
            }
        }
        local_override_targets.push(target);
    }

    if validate_removals {
        validate_direct_dependency_removals(input.package, &override_set)?;
    }

    let package_extensions = if package_extensions_config.entries.is_empty() {
        lpm_resolver::PackageExtensionSet::empty_arc()
    } else {
        Arc::new(compile_package_extensions(&package_extensions_config)?)
    };

    Ok(OverrideResolutionState {
        lpm_overrides: lpm_overrides_map.into_owned(),
        overrides: overrides_map,
        resolutions: resolutions_map,
        pnpm_overrides: pnpm_overrides_map,
        override_catalogs,
        override_catalog_resolutions,
        dependency_catalog_resolution_count,
        override_set,
        package_extensions,
        local_override_targets,
        unsupported_warnings,
    })
}

fn resolve_effective_package_extensions(
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    is_workspace_root: bool,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Result<
    (
        lpm_workspace::PackageExtensionsConfig,
        Vec<lpm_workspace::CatalogProtocolResolution>,
    ),
    LpmError,
> {
    let root_top_level_raw =
        workspace_root.and_then(|root| root.top_level_package_extensions_value());
    let root_pnpm_raw = workspace_root.and_then(|root| root.pnpm_package_extensions_value());
    let root_yaml_raw = workspace_root
        .and_then(|root| root.lpm.as_ref())
        .and_then(|lpm| lpm.workspace_yaml_package_extensions.as_ref());
    let root_json_raw = workspace_root
        .and_then(|root| root.lpm.as_ref())
        .and_then(|lpm| lpm.package_extensions.as_ref());
    let pkg_top_level_raw = if !is_workspace_root {
        package.top_level_package_extensions_value()
    } else {
        None
    };
    let pkg_pnpm_raw = if workspace_root.is_none() {
        package.pnpm_package_extensions_value()
    } else {
        None
    };
    let pkg_yaml_raw = if workspace_root.is_none() {
        package
            .lpm
            .as_ref()
            .and_then(|lpm| lpm.workspace_yaml_package_extensions.as_ref())
    } else {
        None
    };
    let pkg_json_raw = if !is_workspace_root {
        package
            .lpm
            .as_ref()
            .and_then(|lpm| lpm.package_extensions.as_ref())
    } else {
        None
    };
    if root_top_level_raw.is_none()
        && root_pnpm_raw.is_none()
        && root_yaml_raw.is_none()
        && root_json_raw.is_none()
        && pkg_top_level_raw.is_none()
        && pkg_pnpm_raw.is_none()
        && pkg_yaml_raw.is_none()
        && pkg_json_raw.is_none()
    {
        return Ok((
            lpm_workspace::PackageExtensionsConfig::default(),
            Vec::new(),
        ));
    }

    let mut merged = lpm_workspace::PackageExtensionsConfig::default();
    if let Some(raw) = root_top_level_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw))
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid packageExtensions in workspace root package.json: {error}"
                ))
            })?
            .with_keep_existing_on_conflict();
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = root_pnpm_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw))
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid pnpm.packageExtensions in workspace root package.json: {error}"
                ))
            })?
            .with_keep_existing_on_conflict();
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = root_yaml_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw))
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid packageExtensions in pnpm-workspace.yaml: {error}"
                ))
            })?
            .with_keep_existing_on_conflict();
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = root_json_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw)).map_err(|error| {
            LpmError::PackageJson(format!(
                "invalid packageExtensions in workspace root package.json: {error}"
            ))
        })?;
        if root_yaml_raw.is_some() {
            for (selector, spec) in &cfg.entries {
                if merged
                    .entries
                    .get(selector)
                    .is_some_and(|prev| !prev.same_rules(spec))
                {
                    tracing::warn!(
                        selector = %selector,
                        "package.json lpm.packageExtensions entry takes precedence over pnpm-workspace.yaml packageExtensions entry",
                    );
                }
            }
        }
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = pkg_top_level_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw))
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid packageExtensions in package.json: {error}"
                ))
            })?
            .with_keep_existing_on_conflict();
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = pkg_pnpm_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw))
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid pnpm.packageExtensions in package.json: {error}"
                ))
            })?
            .with_keep_existing_on_conflict();
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = pkg_yaml_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw))
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid packageExtensions in pnpm-workspace.yaml: {error}"
                ))
            })?
            .with_keep_existing_on_conflict();
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }
    if let Some(raw) = pkg_json_raw {
        let cfg = lpm_workspace::parse_package_extensions(Some(raw)).map_err(|error| {
            LpmError::PackageJson(format!(
                "invalid packageExtensions in package.json: {error}"
            ))
        })?;
        if pkg_yaml_raw.is_some() {
            for (selector, spec) in &cfg.entries {
                if merged
                    .entries
                    .get(selector)
                    .is_some_and(|prev| !prev.same_rules(spec))
                {
                    tracing::warn!(
                        selector = %selector,
                        "package.json lpm.packageExtensions entry takes precedence over pnpm-workspace.yaml packageExtensions entry",
                    );
                }
            }
        }
        merged = lpm_workspace::merge_package_extensions(&merged, &cfg);
    }

    if merged.entries.is_empty() {
        return Ok((merged, Vec::new()));
    }
    lpm_workspace::resolve_package_extensions_catalogs(&merged, catalogs).map_err(|error| {
        LpmError::PackageJson(format!(
            "failed to resolve catalog reference in packageExtensions: {error}"
        ))
    })
}

pub fn compile_package_extensions(
    config: &lpm_workspace::PackageExtensionsConfig,
) -> Result<lpm_resolver::PackageExtensionSet, LpmError> {
    if config.entries.is_empty() {
        return Ok(lpm_resolver::PackageExtensionSet::empty());
    }
    let inputs: std::collections::BTreeMap<String, lpm_resolver::PackageExtensionInput> = config
        .entries
        .iter()
        .map(|(selector, spec)| {
            let meta_optional = spec
                .peer_dependencies_meta
                .iter()
                .filter_map(|(peer, meta)| meta.optional.map(|optional| (peer.clone(), optional)))
                .collect();
            (
                selector.clone(),
                lpm_resolver::PackageExtensionInput {
                    dependencies: spec.dependencies.clone(),
                    optional_dependencies: spec.optional_dependencies.clone(),
                    peer_dependencies: spec.peer_dependencies.clone(),
                    peer_dependencies_meta_optional: meta_optional,
                    keep_existing_on_conflict: spec.keep_existing_on_conflict,
                    lenient_dependencies: spec.lenient_dependencies.clone(),
                    lenient_peer_dependencies: spec.lenient_peer_dependencies.clone(),
                },
            )
        })
        .collect();
    lpm_resolver::PackageExtensionSet::compile(&inputs).map_err(|error| {
        LpmError::PackageJson(format!("invalid packageExtensions configuration: {error}"))
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_effective_override_map<'a>(
    package_overrides: &'a HashMap<String, String>,
    root_overrides: Option<&'a HashMap<String, String>>,
    root_manifest: &lpm_workspace::PackageJson,
    catalogs: &HashMap<String, HashMap<String, String>>,
    workspace: Option<&lpm_workspace::Workspace>,
    package_base_dir: Option<&Path>,
    root_base_dir: Option<&Path>,
    package_yaml_keys: Option<&HashSet<String>>,
    root_yaml_keys: Option<&HashSet<String>>,
    allow_unexpanded_workspace: bool,
    skip_invalid_local_overrides: bool,
) -> Result<OverrideCatalogResolution<'a>, LpmError> {
    let Some(root_overrides) = root_overrides.filter(|root| !root.is_empty()) else {
        return resolve_override_targets_in_map(
            package_overrides,
            root_manifest,
            catalogs,
            workspace,
            package_base_dir,
            root_base_dir,
            package_yaml_keys,
            allow_unexpanded_workspace,
            skip_invalid_local_overrides,
        );
    };
    if package_overrides.is_empty() {
        return resolve_override_targets_in_map(
            root_overrides,
            root_manifest,
            catalogs,
            workspace,
            root_base_dir,
            root_base_dir,
            root_yaml_keys,
            allow_unexpanded_workspace,
            skip_invalid_local_overrides,
        );
    }
    if std::ptr::eq(root_overrides, package_overrides) {
        return resolve_override_targets_in_map(
            root_overrides,
            root_manifest,
            catalogs,
            workspace,
            root_base_dir.or(package_base_dir),
            root_base_dir,
            root_yaml_keys.or(package_yaml_keys),
            allow_unexpanded_workspace,
            skip_invalid_local_overrides,
        );
    }
    if root_overrides == package_overrides {
        return resolve_override_targets_in_map(
            package_overrides,
            root_manifest,
            catalogs,
            workspace,
            package_base_dir.or(root_base_dir),
            root_base_dir,
            package_yaml_keys.or(root_yaml_keys),
            allow_unexpanded_workspace,
            skip_invalid_local_overrides,
        );
    }

    let (resolved_root, mut catalog_resolutions, mut local_targets) =
        resolve_override_targets_in_map(
            root_overrides,
            root_manifest,
            catalogs,
            workspace,
            root_base_dir,
            root_base_dir,
            root_yaml_keys,
            allow_unexpanded_workspace,
            skip_invalid_local_overrides,
        )?;
    let (resolved_pkg, pkg_catalogs, pkg_local_targets) = resolve_override_targets_in_map(
        package_overrides,
        root_manifest,
        catalogs,
        workspace,
        package_base_dir,
        root_base_dir,
        package_yaml_keys,
        allow_unexpanded_workspace,
        skip_invalid_local_overrides,
    )?;
    let mut effective = HashMap::with_capacity(resolved_root.len() + resolved_pkg.len());
    effective.extend(
        resolved_root
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    effective.extend(
        resolved_pkg
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    extend_catalog_resolutions(&mut catalog_resolutions, pkg_catalogs);
    // Drop root local targets whose selector key was overridden by package_overrides.
    local_targets.retain(|item| !resolved_pkg.contains_key(&item.selector_key));
    local_targets.extend(pkg_local_targets);
    Ok((Cow::Owned(effective), catalog_resolutions, local_targets))
}

pub fn expand_override_map_references<'a>(
    overrides: &'a HashMap<String, String>,
    root_manifest: &lpm_workspace::PackageJson,
    catalogs: &HashMap<String, HashMap<String, String>>,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<Cow<'a, HashMap<String, String>>, LpmError> {
    let base_dir = workspace.map(|ws| ws.root.as_path());
    let (expanded, _, _) = resolve_override_targets_in_map(
        overrides,
        root_manifest,
        catalogs,
        workspace,
        base_dir,
        base_dir,
        Some(&root_manifest.workspace_yaml_override_keys),
        false,
        false,
    )?;
    Ok(expanded)
}

pub fn expand_resolution_map_references<'a>(
    resolutions: &'a HashMap<String, String>,
    root_manifest: &lpm_workspace::PackageJson,
    catalogs: &HashMap<String, HashMap<String, String>>,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<Cow<'a, HashMap<String, String>>, LpmError> {
    let base_dir = workspace.map(|ws| ws.root.as_path());
    let (expanded, _, _) = resolve_override_targets_in_map(
        resolutions,
        root_manifest,
        catalogs,
        workspace,
        base_dir,
        base_dir,
        None,
        workspace.is_none(),
        true,
    )?;
    Ok(expanded)
}

/// Expanded and filtered root-importer override maps matching the exact
/// representation written into `lpm.lock` `ImporterSnapshot`s during install.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootOverrideSnapshots {
    pub lpm_overrides: BTreeMap<String, String>,
    pub overrides: BTreeMap<String, String>,
    pub resolutions: BTreeMap<String, String>,
    pub pnpm_overrides: BTreeMap<String, String>,
}

/// Compute the effective root override maps (`lpm.overrides`, `overrides`,
/// `resolutions`, `pnpm.overrides`) for `workspace` using the installer's exact
/// reference expansion (`$pkg`, `workspace:*`, `catalog:` including nested
/// selectors) and unsupported-value filtering.
pub fn compute_root_override_snapshots(
    workspace: &lpm_workspace::Workspace,
) -> Result<RootOverrideSnapshots, LpmError> {
    compute_importer_override_snapshots(workspace, &workspace.root_package)
}

/// Compute the effective merged override maps (`root` + `package`) for a
/// specific workspace importer using the installer's exact reference expansion
/// and unsupported-value filtering.
pub fn compute_importer_override_snapshots(
    workspace: &lpm_workspace::Workspace,
    package: &lpm_workspace::PackageJson,
) -> Result<RootOverrideSnapshots, LpmError> {
    let root = &workspace.root_package;
    let catalogs = &root.catalogs;
    let empty_map = HashMap::new();
    let pkg_lpm_overrides = package
        .lpm
        .as_ref()
        .map_or(&empty_map, |lpm| &lpm.overrides);
    let root_lpm_overrides = root.lpm.as_ref().map(|lpm| &lpm.overrides);
    let root_dir = Some(workspace.root.as_path());
    let pkg_dir = if std::ptr::eq(package, root) {
        root_dir
    } else {
        workspace
            .members
            .iter()
            .find(|m| std::ptr::eq(&m.package, package))
            .or_else(|| {
                package.name.as_ref().and_then(|name| {
                    workspace
                        .members
                        .iter()
                        .find(|m| m.package.name.as_ref() == Some(name))
                })
            })
            .map(|m| m.path.as_path())
            .or(root_dir)
    };
    let root_yaml_keys = Some(&root.workspace_yaml_override_keys);
    let pkg_yaml_keys = Some(&package.workspace_yaml_override_keys);
    let (lpm_overrides_map, _, _) = resolve_effective_override_map(
        pkg_lpm_overrides,
        root_lpm_overrides,
        root,
        catalogs,
        Some(workspace),
        pkg_dir,
        root_dir,
        pkg_yaml_keys,
        root_yaml_keys,
        false,
        false,
    )?;
    let (overrides_map, _, _) = resolve_effective_override_map(
        &package.overrides,
        Some(&root.overrides),
        root,
        catalogs,
        Some(workspace),
        pkg_dir,
        root_dir,
        pkg_yaml_keys,
        root_yaml_keys,
        false,
        false,
    )?;
    let (resolutions_map, _, _) = resolve_effective_override_map(
        &package.resolutions,
        Some(&root.resolutions),
        root,
        catalogs,
        Some(workspace),
        pkg_dir,
        root_dir,
        None,
        None,
        false,
        true,
    )?;
    let pkg_pnpm = package.pnpm_overrides_map();
    let root_pnpm = root.pnpm_overrides_map();
    let (pnpm_overrides_map, _, _) = resolve_effective_override_map(
        pkg_pnpm,
        Some(root_pnpm),
        root,
        catalogs,
        Some(workspace),
        pkg_dir,
        root_dir,
        None,
        None,
        false,
        true,
    )?;
    let resolutions_filtered: Cow<'_, HashMap<String, String>> =
        match filter_unsupported_yarn_resolutions_for_context(resolutions_map.as_ref(), false, true)
        {
            Some(filtered) => Cow::Owned(filtered),
            None => resolutions_map,
        };
    let pnpm_filtered: Cow<'_, HashMap<String, String>> =
        match filter_unsupported_pnpm_overrides_for_context(
            pnpm_overrides_map.as_ref(),
            false,
            true,
        ) {
            Some(filtered) => Cow::Owned(filtered),
            None => pnpm_overrides_map,
        };
    let to_btree = |m: &HashMap<String, String>| -> BTreeMap<String, String> {
        m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    Ok(RootOverrideSnapshots {
        lpm_overrides: to_btree(lpm_overrides_map.as_ref()),
        overrides: to_btree(overrides_map.as_ref()),
        resolutions: to_btree(resolutions_filtered.as_ref()),
        pnpm_overrides: to_btree(pnpm_filtered.as_ref()),
    })
}

fn is_raw_npm_workspace_alias(spec: &str) -> bool {
    spec.starts_with("npm:")
        && (spec.contains("workspace:") || spec.contains("local-override:"))
        && lpm_resolver::ranges::parse_npm_alias(spec).is_some_and(|alias| {
            let range = alias.range.trim();
            range.starts_with("workspace:") || range.starts_with("local-override:")
        })
}

fn is_raw_local_override_token(spec: &str) -> bool {
    spec.starts_with("local-override:")
}

fn lexical_contained_path(root: &Path, rel_path: &str) -> Option<PathBuf> {
    use std::path::Component;
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return None;
    }
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let mut joined = root.to_path_buf();
    for seg in parts {
        joined.push(seg);
    }
    Some(joined)
}

fn expand_workspace_override_target(
    raw_key: &str,
    workspace_spec: &str,
    workspace: &lpm_workspace::Workspace,
) -> Result<String, LpmError> {
    let target_name = lpm_resolver::override_selector_target_name(raw_key).map_err(|error| {
        LpmError::PackageJson(format!("invalid override in package.json: {error}"))
    })?;
    let trimmed = workspace_spec.trim();

    let memo_index = crate::workspace_discovery_cache::active_workspace(&workspace.root)
        .filter(|active_ws| std::ptr::eq(active_ws.as_ref(), workspace))
        .and_then(|active_ws| {
            crate::workspace_discovery_cache::memoized(&active_ws, || {
                Ok::<_, std::convert::Infallible>(WorkspaceOverridePackageIndex::new(
                    active_ws.as_ref(),
                ))
            })
            .ok()
        });

    if let Some(rel_path) = lpm_workspace::workspace_relative_path(trimmed) {
        let Some(candidate_lexical) = lexical_contained_path(&workspace.root, rel_path) else {
            return Err(LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace path `{trimmed}` escapes workspace root"
            )));
        };
        let root_canonical = crate::workspace_discovery_cache::canonicalize_cached(&workspace.root)
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: failed to resolve workspace root: {error}"
                ))
            })?;
        let candidate_canonical =
            crate::workspace_discovery_cache::canonicalize_cached(&candidate_lexical).map_err(
                |_| {
                    LpmError::PackageJson(format!(
                        "invalid override `{raw_key}`: workspace path `{trimmed}` does not exist inside workspace"
                    ))
                },
            )?;
        if !candidate_canonical.starts_with(&root_canonical) {
            return Err(LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace path `{trimmed}` escapes workspace root"
            )));
        }
        let matched = if let Some(index) = memo_index.as_ref() {
            index.at_canonical_dir(workspace, &candidate_canonical)
        } else {
            std::iter::once((workspace.root.as_path(), &workspace.root_package))
                .chain(
                    workspace
                        .members
                        .iter()
                        .map(|member| (member.path.as_path(), &member.package)),
                )
                .filter_map(|(path, pkg)| {
                    let canon = crate::workspace_discovery_cache::canonicalize_cached(path).ok()?;
                    (canon == candidate_canonical).then_some(pkg)
                })
                .next()
        }
        .ok_or_else(|| {
            LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace path `{trimmed}` does not match any workspace member"
            ))
        })?;
        let member_name = matched.name.as_deref().ok_or_else(|| {
            LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace member at `{trimmed}` has no `name`"
            ))
        })?;
        let name_count = std::iter::once(&workspace.root_package)
            .chain(workspace.members.iter().map(|m| &m.package))
            .filter(|pkg| pkg.name.as_deref() == Some(member_name))
            .count();
        if name_count > 1 {
            return Err(LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace package `{member_name}` is ambiguous (multiple workspace members share this name)"
            )));
        }
        let member_version_raw = matched.version.as_deref().unwrap_or("0.0.0");
        let parsed_version = lpm_resolver::NpmVersion::parse(member_version_raw).map_err(|_| {
            LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace member `{member_name}` has non-semver version `{member_version_raw}`"
            ))
        })?;
        return if member_name == target_name {
            Ok(format!("workspace:{parsed_version}"))
        } else {
            Ok(format!("npm:{member_name}@workspace:{parsed_version}"))
        };
    }

    let member_name = lpm_workspace::parse_workspace_protocol(&target_name, trimmed)
        .map_or(target_name.as_str(), |(target, _)| target);

    let first = if let Some(index) = memo_index.as_ref() {
        match index.by_name.get(member_name).map(Vec::as_slice) {
            None | Some([]) => {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: workspace package `{member_name}` not found in workspace"
                )));
            }
            Some([idx]) => WorkspaceOverridePackageIndex::package_at(workspace, *idx),
            Some(_) => {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: workspace package `{member_name}` is ambiguous across multiple workspace members"
                )));
            }
        }
    } else {
        let mut matches = std::iter::once(&workspace.root_package)
            .chain(workspace.members.iter().map(|member| &member.package))
            .filter(|pkg| pkg.name.as_deref() == Some(member_name));
        let Some(first) = matches.next() else {
            return Err(LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace package `{member_name}` not found in workspace"
            )));
        };
        if matches.next().is_some() {
            return Err(LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace package `{member_name}` is ambiguous across multiple workspace members"
            )));
        }
        first
    };
    let member_version_raw = first.version.as_deref().unwrap_or("0.0.0");
    let parsed_version = lpm_resolver::NpmVersion::parse(member_version_raw).map_err(|_| {
        LpmError::PackageJson(format!(
            "invalid override `{raw_key}`: workspace member `{member_name}` has non-semver version `{member_version_raw}`"
        ))
    })?;
    lpm_workspace::validate_workspace_protocol_version(member_name, trimmed, member_version_raw)
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: workspace target `{trimmed}` does not match workspace member `{member_name}@{member_version_raw}`: {error}"
            ))
        })?;
    if member_name == target_name {
        Ok(format!("workspace:{parsed_version}"))
    } else {
        Ok(format!("npm:{member_name}@workspace:{parsed_version}"))
    }
}

fn override_target_error(from_yaml: bool, msg: String) -> LpmError {
    if from_yaml {
        LpmError::Workspace(msg)
    } else {
        LpmError::PackageJson(msg)
    }
}

fn expand_local_override_target(
    raw_key: &str,
    local_spec: &str,
    base_dir: &Path,
    from_yaml: bool,
) -> Result<(String, LocalOverrideTarget), LpmError> {
    let source_label = if from_yaml {
        "pnpm-workspace.yaml"
    } else {
        "package.json"
    };
    let target_name = lpm_resolver::override_selector_target_name(raw_key).map_err(|error| {
        override_target_error(
            from_yaml,
            format!("invalid override in {source_label}: {error}"),
        )
    })?;
    let trimmed = local_spec.trim();
    let (is_link, rel_path) = if let Some(rest) = trimmed.strip_prefix("link:") {
        (true, rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("file:") {
        (false, rest.trim())
    } else {
        return Err(override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: unsupported local target `{trimmed}`"
            ),
        ));
    };
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: local path `{trimmed}` is invalid"
            ),
        ));
    }
    let Some(candidate_lexical) = lexical_contained_path(base_dir, rel_path) else {
        return Err(override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: local path `{trimmed}` escapes project root"
            ),
        ));
    };
    let root_canonical =
        crate::workspace_discovery_cache::canonicalize_cached(base_dir).map_err(|error| {
            override_target_error(
                from_yaml,
                format!("invalid override `{raw_key}` in {source_label}: failed to resolve root directory: {error}"),
            )
        })?;
    let candidate_canonical =
        crate::workspace_discovery_cache::canonicalize_cached(&candidate_lexical).map_err(|_| {
            override_target_error(
                from_yaml,
                format!("invalid override `{raw_key}` in {source_label}: local path `{trimmed}` does not exist"),
            )
        })?;
    if !candidate_canonical.starts_with(&root_canonical) {
        return Err(override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: local path `{trimmed}` escapes project root"
            ),
        ));
    }
    if candidate_canonical == root_canonical {
        return Err(override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: local path `{trimmed}` cannot point to the project root itself"
            ),
        ));
    }
    if !candidate_canonical.is_dir() {
        return Err(override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: local target `{trimmed}` must be a directory"
            ),
        ));
    }
    let manifest_path = candidate_canonical.join("package.json");
    let loaded_pkg = if manifest_path.is_file() {
        Some(lpm_workspace::read_package_json(&manifest_path).map_err(|error| {
            override_target_error(
                from_yaml,
                format!(
                    "invalid override `{raw_key}` in {source_label}: failed to read `{trimmed}/package.json`: {error}"
                ),
            )
        })?)
    } else {
        None
    };
    let pkg_name = loaded_pkg
        .as_ref()
        .and_then(|pkg| pkg.name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(target_name.as_str())
        .to_string();
    let version_raw = loaded_pkg
        .as_ref()
        .and_then(|pkg| pkg.version.as_deref())
        .unwrap_or("0.0.0");
    let parsed_version = lpm_resolver::NpmVersion::parse(version_raw).map_err(|_| {
        override_target_error(
            from_yaml,
            format!(
                "invalid override `{raw_key}` in {source_label}: local package `{pkg_name}` at `{trimmed}` has non-semver version `{version_raw}`"
            ),
        )
    })?;
    let mut dependencies = Vec::new();
    let mut peer_dependencies = Vec::new();
    if !is_link && let Some(pkg) = loaded_pkg.as_ref() {
        for (dep_name, dep_range) in &pkg.optional_dependencies {
            dependencies.push((dep_name.clone(), dep_range.clone(), true));
        }
        for (dep_name, dep_range) in &pkg.dependencies {
            if !pkg.optional_dependencies.contains_key(dep_name) {
                dependencies.push((dep_name.clone(), dep_range.clone(), false));
            }
        }
        for (peer_name, peer_range) in &pkg.peer_dependencies {
            let optional = pkg
                .peer_dependencies_meta
                .get(peer_name)
                .is_some_and(|meta| meta.optional);
            peer_dependencies.push((peer_name.clone(), peer_range.clone(), optional));
        }
    }
    let expanded = if pkg_name == target_name {
        format!("local-override:{parsed_version}")
    } else {
        format!("npm:{pkg_name}@local-override:{parsed_version}")
    };
    let target = LocalOverrideTarget {
        source: lpm_resolver::OverrideSource::Overrides,
        selector_key: raw_key.to_string(),
        selector: None,
        name: pkg_name,
        version: parsed_version.to_string(),
        dir: candidate_canonical,
        is_link,
        from_yaml,
        dependencies,
        peer_dependencies,
    };
    Ok((expanded, target))
}

#[allow(clippy::too_many_arguments)]
fn resolve_override_targets_in_map<'a>(
    overrides: &'a HashMap<String, String>,
    root_manifest: &lpm_workspace::PackageJson,
    catalogs: &HashMap<String, HashMap<String, String>>,
    workspace: Option<&lpm_workspace::Workspace>,
    base_dir: Option<&Path>,
    root_base_dir: Option<&Path>,
    yaml_override_keys: Option<&HashSet<String>>,
    allow_unexpanded_workspace: bool,
    skip_invalid_local_overrides: bool,
) -> Result<OverrideCatalogResolution<'a>, LpmError> {
    if !overrides.values().any(|target| {
        let trimmed = target.trim();
        trimmed.starts_with("catalog:")
            || trimmed.starts_with('$')
            || trimmed.starts_with("workspace:")
            || trimmed.starts_with("local-override:")
            || trimmed.starts_with("link:")
            || trimmed.starts_with("file:")
            || is_raw_npm_workspace_alias(trimmed)
    }) {
        return Ok((Cow::Borrowed(overrides), Vec::new(), Vec::new()));
    }

    let mut resolved_overrides = HashMap::with_capacity(overrides.len());
    let mut catalog_resolutions = Vec::new();
    let mut local_targets = Vec::new();

    for (raw_key, raw_target) in overrides {
        let from_yaml = yaml_override_keys.is_some_and(|keys| keys.contains(raw_key));
        let trimmed = raw_target.trim();
        if is_raw_npm_workspace_alias(trimmed) || is_raw_local_override_token(trimmed) {
            return Err(override_target_error(
                from_yaml,
                format!(
                    "invalid override `{raw_key}`: `{raw_target}` cannot use internal `local-override:` or combine `npm:` alias syntax with `workspace:`; use `link:`/`file:` or `workspace:./<path>` instead"
                ),
            ));
        }
        if trimmed.starts_with("link:") || trimmed.starts_with("file:") {
            if let Some(dir) = base_dir {
                match expand_local_override_target(raw_key, trimmed, dir, from_yaml) {
                    Ok((expanded, local_target)) => {
                        resolved_overrides.insert(raw_key.clone(), expanded);
                        local_targets.push(local_target);
                    }
                    Err(_) if skip_invalid_local_overrides => {
                        resolved_overrides.insert(raw_key.clone(), raw_target.clone());
                    }
                    Err(error) => return Err(error),
                }
            } else {
                resolved_overrides.insert(raw_key.clone(), raw_target.clone());
            }
            continue;
        }
        if let Some(ref_name) = trimmed.strip_prefix('$') {
            if ref_name.is_empty() || ref_name.starts_with('$') {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: `{raw_target}` is not a valid `$<package>` root dependency reference"
                )));
            }
            let root_spec = root_manifest
                .optional_dependencies
                .get(ref_name)
                .or_else(|| root_manifest.dependencies.get(ref_name))
                .or_else(|| root_manifest.dev_dependencies.get(ref_name))
                .or_else(|| root_manifest.peer_dependencies.get(ref_name))
                .ok_or_else(|| {
                    LpmError::PackageJson(format!(
                        "invalid override `{raw_key}`: referenced `${ref_name}` is not declared in workspace root dependencies, devDependencies, optionalDependencies, or peerDependencies"
                    ))
                })?;
            let root_trimmed = root_spec.trim();
            if root_trimmed.starts_with('$') {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: root dependency `{ref_name}` cannot recursively reference `{root_spec}`"
                )));
            }
            let expanded = if root_trimmed.starts_with("catalog:") {
                let mut catalog_dep = HashMap::with_capacity(1);
                catalog_dep.insert(ref_name.to_string(), root_trimmed.to_string());
                let resolved = lpm_workspace::resolve_catalog_protocol(&mut catalog_dep, catalogs)
                    .map_err(catalog_protocol_error_to_lpm)?;
                catalog_resolutions.extend(resolved);
                catalog_dep
                    .remove(ref_name)
                    .ok_or_else(|| {
                        LpmError::Internal(format!(
                            "catalog resolution failed: root reference `${ref_name}` was not resolved"
                        ))
                    })?
                    .trim()
                    .to_string()
            } else {
                root_trimmed.to_string()
            };
            if expanded == "-" || expanded.starts_with('$') {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: referenced `${ref_name}` resolves to unsupported specifier `{}` which cannot be used as an override target",
                    lpm_resolver::spec_without_url_secrets(&expanded)
                )));
            }
            if is_raw_npm_workspace_alias(&expanded) {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: referenced `${ref_name}` resolves to unsupported `{}`",
                    lpm_resolver::spec_without_url_secrets(&expanded)
                )));
            }
            if expanded.starts_with("workspace:") {
                if let Some(ws) = workspace {
                    let expanded_ws = expand_workspace_override_target(raw_key, &expanded, ws)?;
                    resolved_overrides.insert(raw_key.clone(), expanded_ws);
                    continue;
                }
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: referenced `${ref_name}` resolves to non-registry specifier `{}` which cannot be used as an override target",
                    lpm_resolver::spec_without_url_secrets(&expanded)
                )));
            }
            if (expanded.starts_with("link:") || expanded.starts_with("file:"))
                && let Some(dir) = root_base_dir.or(base_dir)
            {
                match expand_local_override_target(raw_key, &expanded, dir, from_yaml) {
                    Ok((expanded_local, local_target)) => {
                        resolved_overrides.insert(raw_key.clone(), expanded_local);
                        local_targets.push(local_target);
                    }
                    Err(_) if skip_invalid_local_overrides => {
                        resolved_overrides.insert(raw_key.clone(), expanded);
                    }
                    Err(error) => return Err(error),
                }
                continue;
            }
            if lpm_resolver::exotic_subdep_kind(&expanded).is_some() || expanded.starts_with("jsr:")
            {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: referenced `${ref_name}` resolves to non-registry specifier `{}` which cannot be used as an override target",
                    lpm_resolver::spec_without_url_secrets(&expanded)
                )));
            }
            resolved_overrides.insert(raw_key.clone(), expanded);
            continue;
        }

        if trimmed.starts_with("workspace:") {
            if let Some(ws) = workspace {
                let expanded_ws = expand_workspace_override_target(raw_key, trimmed, ws)?;
                resolved_overrides.insert(raw_key.clone(), expanded_ws);
            } else if allow_unexpanded_workspace {
                resolved_overrides.insert(raw_key.clone(), raw_target.clone());
            } else {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: workspace target `{trimmed}` cannot be resolved outside a workspace"
                )));
            }
            continue;
        }

        if !trimmed.starts_with("catalog:") {
            resolved_overrides.insert(raw_key.clone(), raw_target.clone());
            continue;
        }

        let target_name =
            lpm_resolver::override_selector_target_name(raw_key).map_err(|error| {
                LpmError::PackageJson(format!("invalid override in package.json: {error}"))
            })?;
        let mut catalog_dep = HashMap::with_capacity(1);
        catalog_dep.insert(target_name.clone(), trimmed.to_string());
        let resolved = lpm_workspace::resolve_catalog_protocol(&mut catalog_dep, catalogs)
            .map_err(catalog_protocol_error_to_lpm)?;
        let resolved_target = catalog_dep.remove(&target_name).ok_or_else(|| {
            LpmError::Internal(format!(
                "catalog resolution failed: override target `{target_name}` was not resolved"
            ))
        })?;
        if is_raw_npm_workspace_alias(resolved_target.trim()) {
            return Err(LpmError::PackageJson(format!(
                "invalid override `{raw_key}`: catalog reference `{trimmed}` resolves to unsupported `{resolved_target}`"
            )));
        }
        let final_target = if resolved_target.trim().starts_with("workspace:") {
            if let Some(ws) = workspace {
                expand_workspace_override_target(raw_key, resolved_target.trim(), ws)?
            } else {
                return Err(LpmError::PackageJson(format!(
                    "invalid override `{raw_key}`: catalog reference `{trimmed}` resolves to workspace target `{resolved_target}` outside a workspace"
                )));
            }
        } else if (resolved_target.trim().starts_with("link:")
            || resolved_target.trim().starts_with("file:"))
            && let Some(dir) = root_base_dir.or(base_dir)
        {
            match expand_local_override_target(raw_key, resolved_target.trim(), dir, from_yaml) {
                Ok((expanded_local, local_target)) => {
                    local_targets.push(local_target);
                    expanded_local
                }
                Err(_) if skip_invalid_local_overrides => resolved_target,
                Err(error) => return Err(error),
            }
        } else {
            resolved_target
        };
        resolved_overrides.insert(raw_key.clone(), final_target);
        catalog_resolutions.extend(resolved);
    }

    Ok((
        Cow::Owned(resolved_overrides),
        catalog_resolutions,
        local_targets,
    ))
}

pub(super) fn extend_catalog_resolutions(
    catalog_resolutions: &mut Vec<lpm_workspace::CatalogProtocolResolution>,
    incoming: Vec<lpm_workspace::CatalogProtocolResolution>,
) {
    for resolution in incoming {
        push_catalog_resolution(catalog_resolutions, resolution);
    }
}

pub(super) fn push_catalog_resolution(
    catalog_resolutions: &mut Vec<lpm_workspace::CatalogProtocolResolution>,
    resolution: lpm_workspace::CatalogProtocolResolution,
) {
    if catalog_resolutions.iter().any(|existing| {
        existing.catalog_name == resolution.catalog_name
            && existing.package_name == resolution.package_name
    }) {
        return;
    }
    catalog_resolutions.push(resolution);
}

pub(super) fn catalog_resolutions_for_lockfile(
    dependency_catalog_resolutions: &[lpm_workspace::CatalogProtocolResolution],
    override_catalog_resolutions: &[lpm_workspace::CatalogProtocolResolution],
    applied_overrides: &[OverrideHit],
    packages: &[InstallPackage],
    linked_member_versions: &HashMap<String, String>,
) -> Vec<lpm_workspace::CatalogProtocolResolution> {
    let mut catalog_resolutions = Vec::with_capacity(
        dependency_catalog_resolutions.len() + override_catalog_resolutions.len(),
    );
    catalog_resolutions.extend_from_slice(dependency_catalog_resolutions);

    for resolution in override_catalog_resolutions {
        let override_applied = applied_overrides
            .iter()
            .any(|hit| hit.package == resolution.package_name && hit.to_version != "-");
        if !override_applied {
            continue;
        }
        let installed = resolved_catalog_version_from_install_packages(resolution, packages)
            .is_some()
            || linked_member_versions.contains_key(&resolution.package_name);
        if installed {
            push_catalog_resolution(&mut catalog_resolutions, resolution.clone());
        }
    }

    catalog_resolutions
}

pub(super) fn catalog_snapshot_from_install_packages(
    catalog_resolutions: &[lpm_workspace::CatalogProtocolResolution],
    packages: &[InstallPackage],
    linked_member_versions: &HashMap<String, String>,
) -> Result<lpm_lockfile::CatalogSnapshots, LpmError> {
    if catalog_resolutions.is_empty() {
        return Ok(lpm_lockfile::CatalogSnapshots::new());
    }

    let mut snapshots = lpm_lockfile::CatalogSnapshots::new();
    for resolution in catalog_resolutions {
        let resolved_version = resolved_catalog_version_from_install_packages(resolution, packages)
            .or_else(|| {
                linked_member_versions
                    .get(&resolution.package_name)
                    .cloned()
            })
            .ok_or_else(|| {
                LpmError::Internal(format!(
                    "catalog snapshot: resolver did not report a concrete version for `{}`",
                    resolution.package_name
                ))
            })?;
        snapshots
            .entry(resolution.catalog_name.clone())
            .or_default()
            .insert(
                resolution.package_name.clone(),
                lpm_lockfile::CatalogSnapshotEntry {
                    specifier: resolution.specifier.clone(),
                    version: resolved_version,
                    reference: resolution.reference.clone(),
                },
            );
    }

    Ok(snapshots)
}

pub(super) fn resolved_catalog_version_from_install_packages(
    resolution: &lpm_workspace::CatalogProtocolResolution,
    packages: &[InstallPackage],
) -> Option<String> {
    let alias = lpm_resolver::ranges::parse_npm_alias(&resolution.specifier);
    let target_name = alias
        .as_ref()
        .map_or(resolution.package_name.as_str(), |a| a.target.as_str());
    let range_str = alias
        .as_ref()
        .map_or(resolution.specifier.as_str(), |a| a.range.as_str());
    let requested_range = lpm_resolver::NpmRange::parse(range_str).ok();
    let mut direct_match: Option<&InstallPackage> = None;
    let mut first_match: Option<&InstallPackage> = None;
    let mut best_satisfying: Option<(lpm_resolver::NpmVersion, &InstallPackage)> = None;
    let mut best_any: Option<(lpm_resolver::NpmVersion, &InstallPackage)> = None;

    for package in packages.iter().filter(|package| {
        package_matches_catalog_resolution(package, &resolution.package_name)
            || (target_name != resolution.package_name
                && package_matches_catalog_resolution(package, target_name))
    }) {
        if package
            .root_link_names
            .as_ref()
            .is_some_and(|names| names.iter().any(|name| name == &resolution.package_name))
        {
            direct_match = Some(package);
        }
        if first_match.is_none() {
            first_match = Some(package);
        }

        let Ok(version) = lpm_resolver::NpmVersion::parse(&package.version) else {
            continue;
        };

        let better_any = best_any.as_ref().is_none_or(|(best, _)| version > *best);
        if better_any {
            best_any = Some((version.clone(), package));
        }

        if let Some(range) = requested_range.as_ref()
            && range.satisfies(&version)
        {
            let better_satisfying = best_satisfying
                .as_ref()
                .is_none_or(|(best, _)| version > *best);
            if better_satisfying {
                best_satisfying = Some((version, package));
            }
        }
    }

    direct_match
        .map(|package| package.version.clone())
        .or_else(|| best_satisfying.map(|(_, package)| package.version.clone()))
        .or_else(|| best_any.map(|(_, package)| package.version.clone()))
        .or_else(|| first_match.map(|package| package.version.clone()))
}

pub(super) fn package_matches_catalog_resolution(
    package: &InstallPackage,
    package_name: &str,
) -> bool {
    package.name == package_name
        || package
            .root_link_names
            .as_ref()
            .is_some_and(|names| names.iter().any(|name| name == package_name))
}

/// The catalog resolutions an install compares with the lockfile's catalog
/// snapshot: its dependencies' first, then those its overrides and
/// resolutions name.
#[derive(Clone, Copy, Default)]
pub(super) struct CatalogResolutions<'a> {
    all: &'a [lpm_workspace::CatalogProtocolResolution],
    dependency_count: usize,
}

impl<'a> CatalogResolutions<'a> {
    pub(super) fn new(
        all: &'a [lpm_workspace::CatalogProtocolResolution],
        dependency_count: usize,
    ) -> Self {
        debug_assert!(dependency_count <= all.len());
        Self {
            all,
            dependency_count: dependency_count.min(all.len()),
        }
    }

    #[inline]
    fn dependencies(self) -> &'a [lpm_workspace::CatalogProtocolResolution] {
        &self.all[..self.dependency_count]
    }
}

#[cfg(test)]
pub(super) fn lockfile_catalog_snapshots_match_current(
    lockfile: &lpm_lockfile::Lockfile,
    deps: &HashMap<String, String>,
    dependency_resolutions: &[lpm_workspace::CatalogProtocolResolution],
    override_resolutions: &[lpm_workspace::CatalogProtocolResolution],
) -> bool {
    let packages = lockfile.packages.iter().collect::<Vec<_>>();
    let all = [dependency_resolutions, override_resolutions].concat();
    lockfile_catalog_snapshots_match_rows(
        lockfile,
        &LockedRows::indexed(&packages),
        deps,
        CatalogResolutions::new(&all, dependency_resolutions.len()),
        &HashSet::new(),
    )
}

fn lockfile_catalog_snapshots_match_rows(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    deps: &HashMap<String, String>,
    catalog_resolutions: CatalogResolutions<'_>,
    optional_root_names: &HashSet<String>,
) -> bool {
    let mut current_resolutions = HashMap::with_capacity(catalog_resolutions.all.len());
    for resolution in catalog_resolutions.all {
        let key = (
            resolution.catalog_name.as_str(),
            resolution.package_name.as_str(),
        );
        if current_resolutions.insert(key, resolution).is_some() {
            return false;
        }
    }

    let looked_up_as_root = |package_name: &str| {
        deps.contains_key(package_name)
            || lockfile.root_resolutions.contains_key(package_name)
            || lockfile.metadata.lockfile_version
                < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
    };
    // An override's snapshot can name a package only other packages depend
    // on, or alias a package to a different target name via `npm:`. Gather
    // the rows of every such package in one pass.
    let transitive_names: HashSet<String> = lockfile
        .catalogs
        .values()
        .flat_map(|entries| entries.iter())
        .filter(|(package_name, _)| !looked_up_as_root(package_name))
        .flat_map(|(package_name, entry)| {
            let alias_target =
                lpm_resolver::ranges::parse_npm_alias(&entry.specifier).map(|alias| alias.target);
            std::iter::once(package_name.clone()).chain(alias_target)
        })
        .collect();
    let mut transitive_rows: HashMap<&str, Vec<&lpm_lockfile::LockedPackage>> =
        HashMap::with_capacity(transitive_names.len());
    if !transitive_names.is_empty() {
        for &package in rows.packages {
            if let Some(package_name) = transitive_names.get(package.name.as_str()) {
                transitive_rows
                    .entry(package_name.as_str())
                    .or_default()
                    .push(package);
            }
        }
    }

    for (catalog_name, entries) in &lockfile.catalogs {
        for (package_name, entry) in entries {
            let Some(resolution) = current_resolutions
                .get(&(catalog_name.as_str(), package_name.as_str()))
                .copied()
            else {
                return false;
            };
            if entry.specifier != resolution.specifier || entry.reference != resolution.reference {
                return false;
            }

            let target = lockfile
                .root_aliases
                .get(package_name)
                .map_or(package_name.as_str(), String::as_str);
            let locked_package = if looked_up_as_root(package_name) {
                let requested_spec = deps
                    .get(package_name)
                    .map_or(resolution.specifier.as_str(), String::as_str);
                select_locked_root_package_from_rows(
                    lockfile,
                    rows,
                    package_name,
                    target,
                    requested_spec,
                )
            } else {
                let alias = lpm_resolver::ranges::parse_npm_alias(&resolution.specifier);
                let target_name = alias
                    .as_ref()
                    .map_or(package_name.as_str(), |a| a.target.as_str());
                let range_str = alias
                    .as_ref()
                    .map_or(resolution.specifier.as_str(), |a| a.range.as_str());
                // Its writer picked the package's best locked version for
                // the catalog range.
                best_locked_candidate(
                    transitive_rows
                        .get(package_name.as_str())
                        .into_iter()
                        .flatten()
                        .chain(
                            (target_name != package_name.as_str())
                                .then(|| transitive_rows.get(target_name))
                                .flatten()
                                .into_iter()
                                .flatten(),
                        )
                        .copied(),
                    lpm_resolver::NpmRange::parse(range_str).ok().as_ref(),
                )
            };
            if locked_package.is_none_or(|package| package.version != entry.version) {
                return false;
            }
        }
    }

    // The install records a snapshot for every catalog dependency it
    // installs, but for an override's catalog entry only when the override
    // changed a selection, which a lockfile alone can't tell. A changed
    // catalog behind an override changes the importer snapshot, which sends
    // a replay to fresh resolution, and the install hash, before this check.
    for resolution in catalog_resolutions.dependencies() {
        let selected_optional = lockfile
            .root_resolutions
            .contains_key(&resolution.package_name)
            && !lockfile
                .ambient_peer_installs
                .contains(&resolution.package_name);
        if deps.contains_key(&resolution.package_name)
            && (!optional_root_names.contains(&resolution.package_name) || selected_optional)
            && !lockfile
                .catalogs
                .get(&resolution.catalog_name)
                .is_some_and(|catalog| catalog.contains_key(&resolution.package_name))
        {
            return false;
        }
    }

    true
}

pub fn requested_range_for_locked_lookup(requested_spec: &str) -> Option<String> {
    match lpm_resolver::Specifier::parse(requested_spec).ok()? {
        lpm_resolver::Specifier::SemverRange(range) => Some(range),
        lpm_resolver::Specifier::NpmAlias { range, .. } => Some(range),
        _ => None,
    }
}

fn select_locked_package_for_requested_spec_from_rows<'a>(
    packages: &[&'a lpm_lockfile::LockedPackage],
    target: &str,
    requested_spec: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let requested_range = requested_range_for_locked_lookup(requested_spec)
        .and_then(|range| lpm_resolver::NpmRange::parse(&range).ok());
    let start = packages.partition_point(|pkg| pkg.name.as_str() < target);
    let end = start + packages[start..].partition_point(|pkg| pkg.name.as_str() == target);
    best_locked_candidate(
        packages[start..end].iter().copied(),
        requested_range.as_ref(),
    )
}

/// The candidate an install picks for a range: the highest version it
/// accepts, else the highest version, else the first candidate.
fn best_locked_candidate<'a>(
    candidates: impl IntoIterator<Item = &'a lpm_lockfile::LockedPackage>,
    requested_range: Option<&lpm_resolver::NpmRange>,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let mut first_match: Option<&lpm_lockfile::LockedPackage> = None;
    let mut best_satisfying: Option<(lpm_resolver::NpmVersion, &lpm_lockfile::LockedPackage)> =
        None;
    let mut best_any: Option<(lpm_resolver::NpmVersion, &lpm_lockfile::LockedPackage)> = None;

    for candidate in candidates {
        if first_match.is_none() {
            first_match = Some(candidate);
        }

        let Ok(version) = lpm_resolver::NpmVersion::parse(&candidate.version) else {
            continue;
        };

        let better_any = best_any.as_ref().is_none_or(|(best, _)| version > *best);
        if better_any {
            best_any = Some((version.clone(), candidate));
        }

        if let Some(range) = requested_range
            && range.satisfies(&version)
        {
            let better_satisfying = best_satisfying
                .as_ref()
                .is_none_or(|(best, _)| version > *best);
            if better_satisfying {
                best_satisfying = Some((version, candidate));
            }
        }
    }

    best_satisfying
        .map(|(_, candidate)| candidate)
        .or_else(|| best_any.map(|(_, candidate)| candidate))
        .or(first_match)
}

pub fn select_locked_root_package<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    local_name: &str,
    target: &str,
    requested_spec: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let packages = lockfile.packages.iter().collect::<Vec<_>>();
    select_locked_root_package_from_rows(
        lockfile,
        &LockedRows::scanned(&packages),
        local_name,
        target,
        requested_spec,
    )
}

/// A lockfile's package rows, optionally indexed by instance.
pub(super) struct LockedRows<'rows, 'a> {
    packages: &'rows [&'a lpm_lockfile::LockedPackage],
    by_instance: Option<HashMap<lpm_common::PackageInstanceId, &'a lpm_lockfile::LockedPackage>>,
}

impl<'rows, 'a> LockedRows<'rows, 'a> {
    /// Indexes the rows once, so looking up every root costs one pass over
    /// them instead of one per root.
    pub(super) fn indexed(packages: &'rows [&'a lpm_lockfile::LockedPackage]) -> Self {
        let mut by_instance = HashMap::with_capacity(packages.len());
        for &package in packages {
            if let Some(instance_id) = package.instance_id {
                by_instance.entry(instance_id).or_insert(package);
            }
        }
        Self {
            packages,
            by_instance: Some(by_instance),
        }
    }

    /// For a single lookup, where building the index costs more than the
    /// scan it saves.
    pub(super) fn scanned(packages: &'rows [&'a lpm_lockfile::LockedPackage]) -> Self {
        Self {
            packages,
            by_instance: None,
        }
    }

    #[inline]
    pub(super) fn instance(
        &self,
        instance_id: lpm_common::PackageInstanceId,
    ) -> Option<&'a lpm_lockfile::LockedPackage> {
        match &self.by_instance {
            Some(by_instance) => by_instance.get(&instance_id).copied(),
            None => self
                .packages
                .iter()
                .copied()
                .find(|package| package.instance_id == Some(instance_id)),
        }
    }
}

fn override_alias_satisfies_root_selection(
    lockfile: &lpm_lockfile::Lockfile,
    local_name: &str,
    target: &str,
    locked_version: &str,
) -> bool {
    for imp in lockfile.importers.values() {
        let mut current = local_name.to_owned();
        let mut visited = HashSet::new();
        for _ in 0..8 {
            if !visited.insert(current.clone()) {
                break;
            }
            let mut next_hop: Option<String> = None;
            for (key, val) in imp
                .lpm_overrides
                .iter()
                .chain(&imp.overrides)
                .chain(&imp.resolutions)
                .chain(&imp.pnpm_overrides)
            {
                if lpm_resolver::override_selector_target_name(key)
                    .ok()
                    .as_deref()
                    != Some(current.as_str())
                {
                    continue;
                }
                let Some(alias) = lpm_resolver::ranges::parse_npm_alias(val) else {
                    continue;
                };
                if alias.target == target {
                    if locked_version_satisfies_requested_range(locked_version, &alias.range) {
                        return true;
                    }
                } else if next_hop.is_none() {
                    next_hop = Some(alias.target);
                }
            }
            let Some(next) = next_hop else {
                break;
            };
            current = next;
        }
    }
    false
}

fn override_workspace_root_matches(
    lockfile: &lpm_lockfile::Lockfile,
    local_name: &str,
    package_name: &str,
    package_version: &str,
    package_source: Option<&str>,
) -> bool {
    matches!(
        package_source.and_then(|s| lpm_lockfile::Source::parse(s).ok()),
        Some(lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. })
    ) && lockfile.importers.values().any(|imp| {
        imp.lpm_overrides
            .iter()
            .chain(imp.overrides.iter())
            .chain(imp.resolutions.iter())
            .chain(imp.pnpm_overrides.iter())
            .any(|(key, val)| {
                let key_targets_local = lpm_resolver::override_selector_target_name(key)
                    .ok()
                    .as_deref()
                    == Some(local_name);
                (key_targets_local
                    && package_name == local_name
                    && strip_expanded_workspace_or_local_proto(val)
                        .is_some_and(|v| v == package_version))
                    || (key_targets_local
                        && lpm_resolver::ranges::parse_npm_alias(val).is_some_and(|alias| {
                            alias.target == package_name
                                && strip_expanded_workspace_or_local_proto(&alias.range)
                                    .is_some_and(|v| v == package_version)
                        }))
            })
    })
}

fn override_direct_range_satisfies_root_selection(
    lockfile: &lpm_lockfile::Lockfile,
    local_name: &str,
    target: &str,
    requested_spec: &str,
    locked_version: &str,
) -> bool {
    let alias = lpm_resolver::ranges::parse_npm_alias(requested_spec);
    let is_manifest_alias = alias.as_ref().is_some_and(|a| a.target == target);
    if target != local_name && !is_manifest_alias {
        return false;
    }
    let requested_range = alias
        .as_ref()
        .map_or(requested_spec, |a| a.range.as_str())
        .trim();
    let requested_exact = lpm_resolver::NpmVersion::parse(requested_range).ok();
    lockfile.importers.values().any(|imp| {
        let sources = [
            (
                &imp.lpm_overrides,
                lpm_resolver::OverrideSource::LpmOverrides,
            ),
            (&imp.overrides, lpm_resolver::OverrideSource::Overrides),
            (&imp.resolutions, lpm_resolver::OverrideSource::Resolutions),
            (
                &imp.pnpm_overrides,
                lpm_resolver::OverrideSource::PnpmOverrides,
            ),
        ];
        sources.into_iter().any(|(map, source)| {
            map.iter().any(|(key, val)| {
                let trimmed = val.trim();
                if trimmed.is_empty()
                    || trimmed == "-"
                    || lpm_resolver::ranges::parse_npm_alias(trimmed).is_some()
                    || trimmed.starts_with("workspace:")
                    || trimmed.starts_with("local-override:")
                {
                    return false;
                }
                let Ok(selector) = lpm_resolver::parse_override_selector(key, source) else {
                    return false;
                };
                let selector_matches_root = match &selector {
                    lpm_resolver::OverrideSelector::Name { name } => name == target,
                    lpm_resolver::OverrideSelector::NameRange { name, range } => {
                        if name != target {
                            false
                        } else if let Some(ref exact_ver) = requested_exact {
                            range.satisfies(exact_ver)
                        } else if let Ok(req_range) = lpm_resolver::NpmRange::parse(requested_range)
                        {
                            range.overlaps_range(&req_range)
                        } else {
                            true
                        }
                    }
                    lpm_resolver::OverrideSelector::Path { .. } => false,
                };
                selector_matches_root
                    && locked_version_satisfies_requested_range(locked_version, trimmed)
            })
        })
    })
}

pub(super) fn select_locked_root_package_from_rows<'a>(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, 'a>,
    local_name: &str,
    target: &str,
    requested_spec: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    if let Some(selection) = lockfile.root_resolutions.get(local_name) {
        if selection.package != target {
            return None;
        }
        // When an alias override redirected a root dependency to a different package
        // (`target != local_name` with a non-alias manifest specifier), verify that an
        // importer override actually redirects `local_name` to `target` and that the
        // locked version satisfies that override's target range.
        let override_aliased_root = target != local_name
            && lpm_resolver::ranges::parse_npm_alias(requested_spec).is_none()
            && override_alias_satisfies_root_selection(
                lockfile,
                local_name,
                target,
                &selection.version,
            );
        let override_workspace_root = override_workspace_root_matches(
            lockfile,
            local_name,
            &selection.package,
            &selection.version,
            selection.source.as_deref(),
        );
        let override_direct_root = !override_aliased_root
            && !override_workspace_root
            && override_direct_range_satisfies_root_selection(
                lockfile,
                local_name,
                target,
                requested_spec,
                &selection.version,
            );
        if lockfile.metadata.lockfile_version
            >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        {
            let instance_id = selection.instance_id?;
            return rows.instance(instance_id).filter(|package| {
                package.name == selection.package
                    && package.version == selection.version
                    && package.source == selection.source
                    && (override_workspace_root
                        || locked_source_kind_matches_requested_spec(package, requested_spec))
                    && (override_aliased_root
                        || override_workspace_root
                        || override_direct_root
                        || locked_version_satisfies_requested_range(
                            &package.version,
                            requested_spec,
                        ))
            });
        }
        return rows
            .packages
            .iter()
            .copied()
            .find(|package| {
                package.name == selection.package
                    && package.version == selection.version
                    && package.source == selection.source
            })
            .filter(|package| {
                (override_workspace_root
                    || locked_source_kind_matches_requested_spec(package, requested_spec))
                    && (override_aliased_root
                        || override_workspace_root
                        || override_direct_root
                        || locked_version_satisfies_requested_range(
                            &package.version,
                            requested_spec,
                        ))
            });
    }
    if lockfile.metadata.lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        return None;
    }

    let requested_range = requested_range_for_locked_lookup(requested_spec)
        .and_then(|range| lpm_resolver::NpmRange::parse(&range).ok());
    let mut candidate = None;
    for package in rows
        .packages
        .iter()
        .copied()
        .filter(|package| package.name == target)
    {
        if let Some(range) = requested_range.as_ref() {
            let Ok(version) = lpm_resolver::NpmVersion::parse(&package.version) else {
                continue;
            };
            if !range.satisfies(&version) {
                continue;
            }
        }
        if candidate.is_some() {
            return None;
        }
        candidate = Some(package);
    }
    candidate.filter(|package| locked_source_kind_matches_requested_spec(package, requested_spec))
}

pub(super) fn select_locked_ambient_root_package_from_rows<'a>(
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&'a lpm_lockfile::LockedPackage],
    local_name: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let selection = lockfile.root_resolutions.get(local_name)?;
    let instance_id = selection.instance_id?;
    packages.iter().copied().find(|package| {
        package.instance_id == Some(instance_id)
            && package.name == selection.package
            && package.version == selection.version
            && package.source == selection.source
    })
}

fn locked_source_kind_matches_requested_spec(
    package: &lpm_lockfile::LockedPackage,
    requested_spec: &str,
) -> bool {
    let Ok(requested) = lpm_resolver::Specifier::parse(requested_spec) else {
        return false;
    };
    match requested {
        lpm_resolver::Specifier::SemverRange(_) | lpm_resolver::Specifier::NpmAlias { .. } => {
            matches!(
                package.source_kind(),
                Some(Ok(lpm_lockfile::Source::Registry { .. })) | None
            )
        }
        lpm_resolver::Specifier::Workspace(_) => {
            if lpm_workspace::workspace_relative_path(requested_spec).is_some() {
                matches!(
                    package.source_kind(),
                    Some(Ok(
                        lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
                    ))
                )
            } else {
                matches!(
                    package.source_kind(),
                    Some(Ok(lpm_lockfile::Source::Directory { .. }))
                )
            }
        }
        lpm_resolver::Specifier::Tarball { url, integrity } => matches!(
            package.source_kind(),
            Some(Ok(lpm_lockfile::Source::Tarball { url: locked_url }))
                if locked_url == url
                    && integrity.as_deref().is_none_or(|declared| {
                        package.integrity.as_deref().is_some_and(|locked_sri| {
                            let Ok(declared_sri) = lpm_common::Sri::parse(declared) else {
                                return false;
                            };
                            let Ok(parsed_locked) = lpm_common::Sri::parse(locked_sri) else {
                                return false;
                            };
                            match lpm_common::compare_sri(declared, locked_sri) {
                                lpm_common::SriComparison::Disagree => false,
                                lpm_common::SriComparison::Agree => {
                                    parsed_locked.strongest_algorithm()
                                        != declared_sri.strongest_algorithm()
                                        || parsed_locked
                                            .strongest_digests_contained_in(&declared_sri)
                                }
                                lpm_common::SriComparison::NoCommonAlgorithm => true,
                            }
                        })
                    })
        ),
        lpm_resolver::Specifier::File { .. } => matches!(
            package.source_kind(),
            Some(Ok(
                lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Tarball { .. }
            ))
        ),
        lpm_resolver::Specifier::Link { .. } => matches!(
            package.source_kind(),
            Some(Ok(lpm_lockfile::Source::Link { .. }))
        ),
        lpm_resolver::Specifier::Git { url, refspec } => matches!(
            package.source_kind(),
            Some(Ok(lpm_lockfile::Source::Git { url: locked_url }))
                if locked_github_source_matches_request(&locked_url, &url, refspec.as_deref())
        ),
    }
}

pub(super) fn locked_github_source_matches_request(
    locked_source: &str,
    requested_url: &str,
    requested_ref: Option<&str>,
) -> bool {
    let Some((locked_url, locked_commit)) = locked_source.rsplit_once('#') else {
        return false;
    };
    if locked_commit.len() != 40
        || !locked_commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        || locked_commit.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return false;
    }
    let Ok(locked_repository) = super::github_source::canonicalize_github_repository(locked_url)
    else {
        return false;
    };
    let Ok(requested_repository) =
        super::github_source::canonicalize_github_repository(requested_url)
    else {
        return false;
    };
    locked_repository == requested_repository
        && requested_ref.is_none_or(|reference| {
            reference.len() != 40
                || !reference.bytes().all(|byte| byte.is_ascii_hexdigit())
                || locked_commit.eq_ignore_ascii_case(reference)
        })
}

fn locked_source_identity_matches_requested_spec(
    package: &lpm_lockfile::LockedPackage,
    requested_spec: &str,
    lockfile_dir: &Path,
) -> bool {
    let Ok(requested) = lpm_resolver::Specifier::parse(requested_spec) else {
        return false;
    };
    match (requested, package.source_kind()) {
        (
            lpm_resolver::Specifier::File { path },
            Some(Ok(lpm_lockfile::Source::Directory { path: locked_path })),
        ) => canonical_source_paths_match(lockfile_dir, &path, &locked_path),
        (
            lpm_resolver::Specifier::Link { path },
            Some(Ok(lpm_lockfile::Source::Link { path: locked_path })),
        ) => link_folder_paths_match(lockfile_dir, &path, &locked_path),
        (
            lpm_resolver::Specifier::Workspace(path),
            Some(Ok(lpm_lockfile::Source::Link { path: locked_path })),
        ) if lpm_workspace::workspace_relative_path(requested_spec).is_some() => {
            link_folder_paths_match(lockfile_dir, &path, &locked_path)
        }
        (
            lpm_resolver::Specifier::Workspace(path),
            Some(Ok(lpm_lockfile::Source::Directory { path: locked_path })),
        ) if lpm_workspace::workspace_relative_path(requested_spec).is_some() => {
            canonical_source_paths_match(lockfile_dir, &path, &locked_path)
        }
        (
            lpm_resolver::Specifier::File { path },
            Some(Ok(lpm_lockfile::Source::Tarball { url })),
        ) => url.strip_prefix("file:").is_some_and(|locked_path| {
            canonical_source_paths_match(lockfile_dir, &path, locked_path)
        }),
        _ => locked_source_kind_matches_requested_spec(package, requested_spec),
    }
}

/// Whether two `link:` paths relative to `lockfile_dir` name one folder,
/// which may not exist yet.
fn link_folder_paths_match(lockfile_dir: &Path, requested: &str, locked: &str) -> bool {
    link_folder_path(&lockfile_dir.join(requested)) == link_folder_path(&lockfile_dir.join(locked))
}

fn canonical_source_paths_match(lockfile_dir: &Path, requested: &str, locked: &str) -> bool {
    let (Ok(requested), Ok(locked)) = (
        lockfile_dir.join(requested).canonicalize(),
        lockfile_dir.join(locked).canonicalize(),
    ) else {
        return false;
    };
    requested == locked
}

fn locked_version_satisfies_requested_range(version: &str, requested_spec: &str) -> bool {
    let Some(requested_range) = requested_range_for_locked_lookup(requested_spec) else {
        return true;
    };
    let Ok(requested_range) = lpm_resolver::NpmRange::parse(&requested_range) else {
        return false;
    };
    lpm_resolver::NpmVersion::parse(version).is_ok_and(|version| {
        requested_range.satisfies(&version)
            || ((requested_range.is_wildcard() || requested_range.is_latest_tag())
                && version.is_prerelease())
    })
}

fn collect_locked_direct_versions_from_rows(
    pkg: &lpm_workspace::PackageJson,
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&lpm_lockfile::LockedPackage],
) -> HashMap<String, String> {
    let mut versions = HashMap::with_capacity(pkg.dependencies.len() + pkg.dev_dependencies.len());

    for (local, requested_spec) in pkg.dependencies.iter().chain(pkg.dev_dependencies.iter()) {
        let target = lockfile
            .root_aliases
            .get(local)
            .cloned()
            .unwrap_or_else(|| local.clone());
        if let Some(candidate) =
            select_locked_package_for_requested_spec_from_rows(packages, &target, requested_spec)
        {
            versions
                .entry(local.clone())
                .or_insert_with(|| candidate.version.clone());
        }
    }

    versions
}

pub(super) fn install_package_is_direct(
    root_link_names: Option<&[String]>,
    deps: &HashMap<String, String>,
) -> bool {
    root_link_names.is_some_and(|names| names.iter().any(|local| deps.contains_key(local)))
}

pub(super) fn platform_meta_from_lockfile(
    lp: &lpm_lockfile::LockedPackage,
) -> Option<lpm_resolver::PlatformMeta> {
    if lp.os.is_empty() && lp.cpu.is_empty() && lp.libc.is_empty() {
        return None;
    }
    Some(lpm_resolver::PlatformMeta {
        os: lp.os.clone(),
        cpu: lp.cpu.clone(),
        libc: lp.libc.clone(),
    })
}

pub(super) fn package_platform_compatible(package: &InstallPackage) -> bool {
    package
        .platform
        .as_ref()
        .is_none_or(lpm_resolver::is_platform_compatible)
}

pub(super) struct PackageTraversalIndex<'a> {
    by_instance: HashMap<lpm_common::PackageInstanceId, usize>,
    registry_by_coordinate: HashMap<(&'a str, &'a str), usize>,
    source_by_wrapper: HashMap<String, usize>,
}

fn packages_need_fallback_edge_index(packages: &[InstallPackage]) -> bool {
    packages.iter().any(|package| {
        package
            .dependencies
            .iter()
            .any(|(local_name, _)| !package.dependency_targets.contains_key(local_name))
            || package
                .peers
                .iter()
                .any(|peer| !package.peer_targets.contains_key(&peer.local_name))
    })
}

impl<'a> PackageTraversalIndex<'a> {
    pub(super) fn new(packages: &'a [InstallPackage]) -> Self {
        let mut by_instance = HashMap::with_capacity(packages.len());
        let needs_fallback = packages_need_fallback_edge_index(packages);
        let mut registry_by_coordinate = if needs_fallback {
            HashMap::with_capacity(packages.len())
        } else {
            HashMap::new()
        };
        let mut source_by_wrapper = HashMap::new();
        for (index, package) in packages.iter().enumerate() {
            if let Some(instance_id) = package.instance_id {
                by_instance.insert(instance_id, index);
            }
            if needs_fallback {
                if matches!(
                    package.source_kind(),
                    Ok(lpm_lockfile::Source::Registry { .. })
                ) {
                    registry_by_coordinate
                        .entry((package.name.as_str(), package.version.as_str()))
                        .or_insert(index);
                }
                if let Some(wrapper_id) = package.wrapper_id_for_source() {
                    source_by_wrapper.entry(wrapper_id).or_insert(index);
                }
            }
        }
        Self {
            by_instance,
            registry_by_coordinate,
            source_by_wrapper,
        }
    }

    pub(super) fn dependency(
        &self,
        package: &InstallPackage,
        local_name: &str,
        version: &str,
    ) -> Option<usize> {
        if let Some(instance_id) = package.dependency_targets.get(local_name) {
            return self.by_instance.get(instance_id).copied();
        }
        let target = package
            .aliases
            .get(local_name)
            .map_or(local_name, String::as_str);
        self.source_by_wrapper
            .get(version)
            .or_else(|| self.registry_by_coordinate.get(&(target, version)))
            .copied()
    }

    pub(super) fn peer(
        &self,
        package: &InstallPackage,
        peer: &lpm_common::PeerEdge,
    ) -> Option<usize> {
        if let Some(instance_id) = package.peer_targets.get(&peer.local_name) {
            return self.by_instance.get(instance_id).copied();
        }
        peer.target_wrapper_id
            .as_ref()
            .and_then(|wrapper_id| self.source_by_wrapper.get(wrapper_id))
            .or_else(|| {
                self.registry_by_coordinate
                    .get(&(peer.target_name.as_str(), peer.target_version.as_str()))
            })
            .copied()
    }
}

fn retain_reachable_edges(
    package: &mut InstallPackage,
    retained_instances: &HashSet<lpm_common::PackageInstanceId>,
    retained_registry_coordinates: &HashSet<String>,
    retained_source_wrappers: &HashSet<String>,
) {
    let dependency_targets = &package.dependency_targets;
    let aliases = &package.aliases;
    let mut removed_dependency_slots = Vec::new();
    package.dependencies.retain(|(local_name, version)| {
        let retained = dependency_targets.get(local_name).map_or_else(
            || {
                let target = aliases
                    .get(local_name)
                    .map_or(local_name.as_str(), String::as_str);
                retained_source_wrappers.contains(version)
                    || retained_registry_coordinates
                        .contains(&link_target_lookup_key(target, version))
            },
            |instance_id| retained_instances.contains(instance_id),
        );
        if !retained {
            removed_dependency_slots.push(local_name.clone());
        }
        retained
    });
    if let Some(optional_dependencies) = &mut package.optional_dependencies
        && !optional_dependencies.is_empty()
        && !removed_dependency_slots.is_empty()
    {
        removed_dependency_slots.sort_unstable();
        optional_dependencies
            .retain(|local_name| removed_dependency_slots.binary_search(local_name).is_err());
    }
    for local_name in removed_dependency_slots {
        package.dependency_targets.remove(&local_name);
        package.aliases.remove(&local_name);
    }

    let peer_targets = &package.peer_targets;
    let mut removed_peer_slots = Vec::new();
    package.peers.retain(|peer| {
        let retained = peer_targets.get(&peer.local_name).map_or_else(
            || {
                peer.target_wrapper_id
                    .as_ref()
                    .is_some_and(|wrapper_id| retained_source_wrappers.contains(wrapper_id))
                    || retained_registry_coordinates.contains(&link_target_lookup_key(
                        &peer.target_name,
                        &peer.target_version,
                    ))
            },
            |instance_id| retained_instances.contains(instance_id),
        );
        if !retained {
            removed_peer_slots.push(peer.local_name.clone());
        }
        retained
    });
    for local_name in removed_peer_slots {
        package.peer_targets.remove(&local_name);
    }
}

/// Drop the `skipped` packages and what only they kept: a package a required
/// path reached before the skip and none reaches after it. An optional peer
/// edge still reaches whatever the skip didn't orphan, as it does when
/// nothing is skipped, and what a kept package requires stays. So a
/// provider only optional peers reach goes when a skipped package also
/// depended on it, as the omit filter decides, and stays otherwise.
pub(super) fn prune_after_skipping(
    packages: &mut Vec<InstallPackage>,
    skipped: &[bool],
    ambient_peer_installs: &[String],
) {
    let _ = prune_after_skipping_returning_kept(packages, skipped, ambient_peer_installs);
}

pub(super) fn prune_after_skipping_returning_kept(
    packages: &mut Vec<InstallPackage>,
    skipped: &[bool],
    ambient_peer_installs: &[String],
) -> Vec<bool> {
    let traversal = PackageTraversalIndex::new(packages);
    // Cascade skipping backward across required dependency edges of optional
    // ancestors: an optional package whose required dependency was skipped
    // cannot load cleanly and must be omitted as well.
    let mut effective_skipped = skipped.to_vec();
    loop {
        let mut changed = false;
        for (index, package) in packages.iter().enumerate() {
            if effective_skipped[index] || !package.optional {
                continue;
            }
            let has_skipped_required_dep =
                package.dependencies.iter().any(|(local_name, version)| {
                    let is_optional_dep = package
                        .optional_dependencies
                        .as_ref()
                        .is_some_and(|opts| opts.contains(local_name));
                    !is_optional_dep
                        && traversal
                            .dependency(package, local_name, version)
                            .is_some_and(|target| effective_skipped[target])
                });
            if has_skipped_required_dep {
                effective_skipped[index] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let ambient_names: HashSet<&str> = ambient_peer_installs.iter().map(String::as_str).collect();
    // Each package's edges as (target, whether an optional peer edge), and
    // the roots, resolved once for the three passes.
    let edges: Vec<Vec<(usize, bool)>> = packages
        .iter()
        .map(|package| {
            let dependencies = package
                .dependencies
                .iter()
                .filter_map(|(local_name, version)| {
                    traversal.dependency(package, local_name, version)
                })
                .map(|next| (next, false));
            let peers = package.peers.iter().filter_map(|peer| {
                traversal
                    .peer(package, peer)
                    .map(|next| (next, peer.optional))
            });
            dependencies.chain(peers).collect()
        })
        .collect();
    let roots: Vec<usize> = packages
        .iter()
        .enumerate()
        .filter(|(_, package)| {
            package.is_direct
                || !package.optional
                    && package.root_link_names.as_ref().is_some_and(|names| {
                        names
                            .iter()
                            .any(|name| !ambient_names.contains(name.as_str()))
                    })
        })
        .map(|(index, _)| index)
        .collect();
    let closure = |included: &dyn Fn(usize) -> bool,
                   enters_through_optional_peer: &dyn Fn(usize) -> bool| {
        let mut reached = vec![false; packages.len()];
        let mut queue: VecDeque<usize> = roots
            .iter()
            .copied()
            .filter(|root| included(*root))
            .collect();
        for &root in &queue {
            reached[root] = true;
        }
        while let Some(index) = queue.pop_front() {
            for &(next, optional_peer) in &edges[index] {
                if !reached[next]
                    && included(next)
                    && (!optional_peer || enters_through_optional_peer(next))
                {
                    reached[next] = true;
                    queue.push_back(next);
                }
            }
        }
        reached
    };
    let kept = |index: usize| !effective_skipped[index];
    let required_before = closure(&|_| true, &|_| false);
    let required_after = closure(&kept, &|_| false);
    let keep = closure(&kept, &|index| {
        required_after[index] || !required_before[index]
    });
    retain_packages(packages, &keep);
    keep
}

/// The local folders a lockfile records as copies, written by an LPM CLI
/// that installed them from the store, which an install links to their
/// folders instead, and the links it records from before their folders held
/// a `package.json` (see [`leave_linked_members_bare`]).
#[derive(Debug, Default)]
pub(super) struct LinkedFolderCopies {
    /// Workspace members, by name.
    pub(super) members: Vec<String>,
    /// `link:` dependencies, by name.
    pub(super) links: Vec<String>,
    /// The `link:` dependencies among `links` whose rows held the folder's
    /// own dependencies, which now come from its own `node_modules`, each
    /// with its folder.
    pub(super) links_with_dependencies: Vec<(String, PathBuf)>,
    /// `link:` dependencies locked before their folders held a
    /// `package.json`, by name.
    pub(super) links_locked_without_manifest: Vec<String>,
}

impl LinkedFolderCopies {
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.members.is_empty()
            && self.links.is_empty()
            && self.links_locked_without_manifest.is_empty()
    }
}

/// The linked manifests of local folders an install reads, by folder and
/// the name a manifest without one takes (see
/// [`read_linked_manifest_semantics`]), each read once.
#[derive(Default)]
pub(super) struct LinkedManifestCache(
    HashMap<(PathBuf, String), Result<Option<LinkedManifestSemantics>, ()>>,
);

impl LinkedManifestCache {
    pub(super) fn get(
        &mut self,
        folder: &Path,
        fallback_name: &str,
    ) -> Result<Option<&LinkedManifestSemantics>, ()> {
        self.0
            .entry((folder.to_path_buf(), fallback_name.to_string()))
            .or_insert_with(|| read_linked_manifest_semantics(folder, fallback_name).map_err(drop))
            .as_ref()
            .map(Option::as_ref)
            .map_err(|_| ())
    }
}

/// Leave the rows of the workspace members in `linked_member_dirs`, and of
/// `link:` folders, without dependency or peer edges, and drop what only
/// those edges reached: such a folder is linked itself, and resolves its
/// own dependencies from its own `node_modules`. Returns the folders a
/// lockfile from an LPM CLI that installed them from the store records:
/// members whose rows had edges or that no package reaches, and links whose
/// rows had edges or record more than the link relies on; and the links it
/// records from before their folders held a manifest. `base_dir` is the
/// directory the rows' sources are relative to; `manifests` holds the
/// manifests already read; `installed_roots` are the packages the install
/// roots outside its dependencies, by instance.
pub(super) fn leave_linked_members_bare(
    packages: &mut Vec<InstallPackage>,
    base_dir: &Path,
    linked_member_dirs: &HashSet<PathBuf>,
    manifests: &mut LinkedManifestCache,
    installed_roots: &HashSet<lpm_common::PackageInstanceId>,
) -> LinkedFolderCopies {
    let mut copies = LinkedFolderCopies::default();
    let mut is_member = vec![false; packages.len()];
    let mut stripped_edges = false;
    let unnamed = unnamed_link_fingerprint();
    for (index, package) in packages.iter_mut().enumerate() {
        let had_edges = !package.dependencies.is_empty() || !package.peers.is_empty();
        if package.is_link_source() {
            let path = package
                .local_folder_source_path()
                .map(|path| base_dir.join(path));
            let mut records_a_copy = false;
            if let Some(Ok(LinkFolder::Folder(folder))) = path.as_deref().map(link_target)
                && let Ok(Some(linked)) = manifests.get(&folder, &package.name)
            {
                if package.manifest_fingerprint.as_deref() == Some(unnamed.as_str()) {
                    copies
                        .links_locked_without_manifest
                        .push(package.name.clone());
                } else {
                    records_a_copy = package.manifest_fingerprint.as_deref()
                        != Some(linked.fingerprint.as_str());
                    package.manifest_fingerprint = Some(linked.fingerprint.clone());
                }
            }
            if had_edges && let Some(path) = &path {
                copies
                    .links_with_dependencies
                    .push((package.name.clone(), link_folder_path(path)));
            }
            if had_edges || records_a_copy {
                copies.links.push(package.name.clone());
            }
        } else {
            let Some(member_dir) = package.linked_member_dir(base_dir, linked_member_dirs) else {
                continue;
            };
            is_member[index] = true;
            // The row records what a project that links the member relies
            // on, so editing the member's own dependencies leaves it current.
            if let Ok(Some(linked)) = manifests.get(&member_dir, &package.name) {
                package.manifest_fingerprint = Some(linked.fingerprint.clone());
            }
            if had_edges {
                copies.members.push(package.name.clone());
            }
        }
        if !had_edges {
            continue;
        }
        stripped_edges = true;
        package.dependencies.clear();
        package.dependency_targets.clear();
        package.aliases.clear();
        package.peers.clear();
        package.peer_targets.clear();
        if let Some(slots) = &mut package.optional_dependencies {
            slots.clear();
        }
    }
    for names in [&mut copies.links, &mut copies.links_locked_without_manifest] {
        names.sort_unstable();
        names.dedup();
    }
    // Only stripped edges strand packages, and only a member's row can be
    // one no package reaches.
    if !stripped_edges && !is_member.contains(&true) {
        return copies;
    }

    let traversal = PackageTraversalIndex::new(packages);
    let mut kept = vec![false; packages.len()];
    let mut queue = VecDeque::with_capacity(packages.len());
    for (idx, package) in packages.iter().enumerate() {
        let root = package.is_direct
            || package
                .root_link_names
                .as_ref()
                .is_some_and(|names| !names.is_empty())
            || package
                .instance_id
                .is_some_and(|instance| installed_roots.contains(&instance));
        if root {
            kept[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(idx) = queue.pop_front() {
        let package = &packages[idx];
        let dependencies = package
            .dependencies
            .iter()
            .filter_map(|(local_name, version)| traversal.dependency(package, local_name, version));
        let peers = package
            .peers
            .iter()
            .filter_map(|peer| traversal.peer(package, peer));
        for next in dependencies.chain(peers) {
            if !kept[next] {
                kept[next] = true;
                queue.push_back(next);
            }
        }
    }
    drop(traversal);
    // A member the project depends on is linked outside the graph, so its
    // row is one an older LPM CLI wrote even when it had no edges.
    copies.members.extend(
        packages
            .iter()
            .zip(&kept)
            .zip(&is_member)
            .filter(|((_, kept), member)| !**kept && **member)
            .map(|((package, _), _)| package.name.clone()),
    );
    copies.members.sort_unstable();
    copies.members.dedup();
    // A link only another link's edges reached goes with them: the project
    // links no such folder, so it records no copy of one.
    let kept_links: HashSet<&str> = packages
        .iter()
        .zip(&kept)
        .filter(|(package, kept)| **kept && package.is_link_source())
        .map(|(package, _)| package.name.as_str())
        .collect();
    copies
        .links
        .retain(|name| kept_links.contains(name.as_str()));
    copies
        .links_locked_without_manifest
        .retain(|name| kept_links.contains(name.as_str()));
    copies
        .links_with_dependencies
        .retain(|(name, _)| kept_links.contains(name.as_str()));
    retain_packages(packages, &kept);
    copies
}

/// Keep the packages `retained` marks, with no edge to a package it drops.
pub(super) fn retain_packages(packages: &mut Vec<InstallPackage>, retained: &[bool]) {
    let kept_count = retained.iter().filter(|kept| **kept).count();
    let needs_fallback = packages
        .iter()
        .zip(retained)
        .filter(|(_, kept)| **kept)
        .any(|(package, _)| {
            package
                .dependencies
                .iter()
                .any(|(local_name, _)| !package.dependency_targets.contains_key(local_name))
                || package
                    .peers
                    .iter()
                    .any(|peer| !package.peer_targets.contains_key(&peer.local_name))
        });
    let mut retained_instances = HashSet::with_capacity(kept_count);
    let mut retained_registry_keys = if needs_fallback {
        HashSet::with_capacity(kept_count)
    } else {
        HashSet::new()
    };
    let mut retained_source_ids = HashSet::new();
    for (package, _) in packages.iter().zip(retained).filter(|(_, kept)| **kept) {
        if let Some(instance_id) = package.instance_id {
            retained_instances.insert(instance_id);
        }
        if needs_fallback {
            if matches!(
                package.source_kind(),
                Ok(lpm_lockfile::Source::Registry { .. })
            ) {
                retained_registry_keys
                    .insert(link_target_lookup_key(&package.name, &package.version));
            }
            if let Some(source_id) = package.wrapper_id_for_source() {
                retained_source_ids.insert(source_id);
            }
        }
    }

    let mut idx = 0usize;
    packages.retain(|_| {
        let keep = retained.get(idx).copied().unwrap_or(false);
        idx += 1;
        keep
    });
    for package in packages.iter_mut() {
        retain_reachable_edges(
            package,
            &retained_instances,
            &retained_registry_keys,
            &retained_source_ids,
        );
    }
}

#[cfg(test)]
pub(super) fn filter_dev_packages(
    packages: &mut Vec<InstallPackage>,
    production_roots: &HashSet<String>,
) -> usize {
    filter_dev_packages_for_install(packages, production_roots, None, &HashSet::new())
}

/// Leave out what only development dependencies need. A root a production
/// package needs as a peer keeps its link.
///
/// With optional dependencies left out too (`omitted_optional_roots`), only
/// the peers that production reaches through required edges keep a root
/// link, and a package that loses its last root link is no longer direct:
/// npm drops a package that only development and optional paths reach
/// (`devOptional`). `--omit dev` alone leaves every root it keeps direct.
pub(super) fn filter_dev_packages_for_install(
    packages: &mut Vec<InstallPackage>,
    production_roots: &HashSet<String>,
    omitted_optional_roots: Option<&HashSet<String>>,
    ambient_names: &HashSet<&str>,
) -> usize {
    if packages.is_empty() {
        return 0;
    }

    let traversal = PackageTraversalIndex::new(packages);

    let mut retained = vec![false; packages.len()];
    let mut queue = VecDeque::with_capacity(packages.len());
    for (idx, package) in packages.iter().enumerate() {
        let is_prod_root = package
            .root_link_names
            .as_ref()
            .is_some_and(|names| names.iter().any(|name| production_roots.contains(name)));
        if is_prod_root && !retained[idx] {
            retained[idx] = true;
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        let package = &packages[idx];
        let dependencies = package
            .dependencies
            .iter()
            .filter_map(|(local_name, version)| traversal.dependency(package, local_name, version));
        let peers = package
            .peers
            .iter()
            .filter_map(|peer| traversal.peer(package, peer));
        for next_idx in dependencies.chain(peers) {
            if !retained[next_idx] {
                retained[next_idx] = true;
                queue.push_back(next_idx);
            }
        }
    }

    let required_from_production = omitted_optional_roots.map(|optional_roots| {
        required_closure(packages, &traversal, ambient_names, |package| {
            package.root_link_names.as_ref().is_some_and(|names| {
                names
                    .iter()
                    .any(|name| production_roots.contains(name) && !optional_roots.contains(name))
            })
        })
    });
    let retained_count = retained.iter().filter(|kept| **kept).count();
    let retained_instances = packages
        .iter()
        .zip(&retained)
        .filter(|(_, kept)| **kept)
        .filter_map(|(package, _)| package.instance_id)
        .collect::<HashSet<_>>();
    let mut retained_registry_keys = HashSet::with_capacity(retained_count);
    let mut retained_source_ids = HashSet::with_capacity(retained_count);
    // The peer names that keep a root link, by the exact provider they name.
    let mut peer_root_links: HashMap<usize, Vec<String>> = HashMap::new();
    for idx in (0..packages.len()).filter(|idx| retained[*idx]) {
        let package = &packages[idx];
        if matches!(
            package.source_kind(),
            Ok(lpm_lockfile::Source::Registry { .. })
        ) {
            retained_registry_keys.insert(link_target_lookup_key(&package.name, &package.version));
        }
        if let Some(source_id) = package.wrapper_id_for_source() {
            retained_source_ids.insert(source_id);
        }
        let required = required_from_production
            .as_ref()
            .is_none_or(|required| required[idx]);
        if required {
            for peer in package
                .peers
                .iter()
                .filter(|peer| required_from_production.is_none() || !peer.optional)
            {
                if let Some(provider) = traversal.peer(package, peer) {
                    peer_root_links
                        .entry(provider)
                        .or_default()
                        .push(peer.local_name.clone());
                }
            }
        }
    }
    drop(traversal);

    let mut kept = Vec::with_capacity(retained_count);
    let mut skipped = 0usize;
    for (idx, mut package) in packages.drain(..).enumerate() {
        if !retained[idx] {
            skipped += 1;
            continue;
        }

        // With optional dependencies left out too, what production requires
        // keeps every root link, as npm keeps a dev declaration of a package
        // production requires.
        let required_by_production = required_from_production
            .as_ref()
            .map(|required| required[idx]);
        if required_by_production != Some(true)
            && let Some(root_link_names) = &mut package.root_link_names
        {
            let peer_links = peer_root_links.get(&idx);
            root_link_names.retain(|name| {
                production_roots.contains(name)
                    || peer_links.is_some_and(|links| links.iter().any(|link| link == name))
            });
            if root_link_names.is_empty() {
                package.root_link_names = None;
                package.is_direct &= required_by_production.is_none();
            }
        }

        retain_reachable_edges(
            &mut package,
            &retained_instances,
            &retained_registry_keys,
            &retained_source_ids,
        );
        kept.push(package);
    }

    *packages = kept;
    skipped
}

#[cfg(test)]
pub(super) fn filter_optional_packages(
    packages: &mut Vec<InstallPackage>,
    optional_roots: &HashSet<String>,
) -> usize {
    filter_optional_packages_for_install(packages, optional_roots, &[])
}

/// The root names an install's omit filters go by.
#[derive(Clone, Copy)]
pub(super) struct OmittedRoots<'a> {
    /// Kept with `--omit dev`.
    pub(super) production: &'a HashSet<String>,
    /// Left out with `--omit optional`.
    pub(super) optional: &'a HashSet<String>,
}

/// Leave out what `omit_policy` omits.
pub(super) fn filter_omitted_packages(
    packages: &mut Vec<InstallPackage>,
    omit_policy: InstallOmitPolicy,
    roots: OmittedRoots<'_>,
    ambient_peer_installs: &[String],
) {
    let ambient_names: HashSet<&str> = ambient_peer_installs.iter().map(String::as_str).collect();
    if omit_policy.dev {
        filter_dev_packages_for_install(
            packages,
            roots.production,
            omit_policy.optional.then_some(roots.optional),
            &ambient_names,
        );
    }
    if omit_policy.optional {
        filter_optional_packages_for_install_with_production_roots(
            packages,
            roots.optional,
            ambient_peer_installs,
            Some(roots.production),
        );
    }
}

#[cfg(test)]
pub(super) fn filter_optional_packages_for_install(
    packages: &mut Vec<InstallPackage>,
    optional_roots: &HashSet<String>,
    ambient_peer_installs: &[String],
) -> usize {
    filter_optional_packages_for_install_with_production_roots(
        packages,
        optional_roots,
        ambient_peer_installs,
        None,
    )
}

fn filter_optional_packages_for_install_with_production_roots(
    packages: &mut Vec<InstallPackage>,
    optional_roots: &HashSet<String>,
    ambient_peer_installs: &[String],
    production_roots: Option<&HashSet<String>>,
) -> usize {
    if packages.is_empty() {
        return 0;
    }

    let original_len = packages.len();
    for package in packages.iter_mut() {
        if let Some(root_link_names) = &mut package.root_link_names {
            root_link_names.retain(|name| !optional_roots.contains(name));
            if root_link_names.is_empty() {
                package.root_link_names = None;
                package.is_direct = false;
            }
        }
    }

    let ambient_names: HashSet<&str> = ambient_peer_installs.iter().map(String::as_str).collect();
    let traversal = PackageTraversalIndex::new(packages);
    let keep_closure = required_closure(packages, &traversal, &ambient_names, |package| {
        (!package.optional
            && (package.is_direct
                || package.root_link_names.as_ref().is_some_and(|names| {
                    names
                        .iter()
                        .any(|name| !ambient_names.contains(name.as_str()))
                })))
            || package.root_link_names.as_ref().is_some_and(|names| {
                names.iter().any(|name| {
                    ambient_names.contains(name.as_str())
                        && production_roots.is_some_and(|prod| prod.contains(name))
                })
            })
    });

    for (package, _) in packages
        .iter_mut()
        .zip(&keep_closure)
        .filter(|(_, kept)| **kept)
    {
        package.optional = false;
    }
    retain_packages(packages, &keep_closure);
    original_len - packages.len()
}

/// What a required path reaches from the packages `is_root` picks: dependency
/// edges except the slots a package records as optional, and required peer
/// edges.
///
/// A package whose optional slots aren't recorded, from a lockfile that
/// predates the record, goes by the package-level `optional` flag instead:
/// it follows a dependency only to a package that isn't optional, unless a
/// required edge kept the package although it is optional, which then keeps
/// all of its dependencies. For a package that declares no optional
/// dependency both rules agree, so a lockfile that records the slots only
/// where there are some installs what the resolution that wrote it did.
fn required_closure(
    packages: &[InstallPackage],
    traversal: &PackageTraversalIndex,
    ambient_names: &HashSet<&str>,
    is_root: impl Fn(&InstallPackage) -> bool,
) -> Vec<bool> {
    let mut keep_closure = vec![false; packages.len()];
    let mut promote_children = vec![false; packages.len()];
    let mut queue = VecDeque::with_capacity(packages.len());
    for (idx, package) in packages.iter().enumerate() {
        if is_root(package) {
            keep_closure[idx] = true;
            if package.optional && package.optional_dependencies.is_none() {
                promote_children[idx] = true;
            }
            queue.push_back(idx);
        }
    }
    let is_ambient_peer = |package: &InstallPackage| -> bool {
        !package.is_direct
            && package.root_link_names.as_ref().is_some_and(|names| {
                names
                    .iter()
                    .any(|name| ambient_names.contains(name.as_str()))
            })
    };
    let mut reached = Reached {
        keep_closure: &mut keep_closure,
        promote_children: &mut promote_children,
        queue: &mut queue,
    };
    while let Some(idx) = reached.queue.pop_front() {
        let package = &packages[idx];
        let force_children = reached.promote_children[idx];
        match package.optional_dependencies.as_deref() {
            Some(optional_slots) => {
                for (local_name, version) in &package.dependencies {
                    if !optional_slots.is_empty()
                        && optional_slots.binary_search(local_name).is_ok()
                    {
                        continue;
                    }
                    if let Some(next_idx) = traversal.dependency(package, local_name, version) {
                        let child = &packages[next_idx];
                        let promote = child.optional && child.optional_dependencies.is_none();
                        reached.reach(next_idx, promote);
                    }
                }
            }
            None => {
                for (local_name, version) in &package.dependencies {
                    if let Some(next_idx) = traversal.dependency(package, local_name, version) {
                        let child = &packages[next_idx];
                        if !child.optional {
                            reached.reach(next_idx, false);
                        } else if force_children || is_ambient_peer(child) {
                            reached.reach(next_idx, child.optional_dependencies.is_none());
                        }
                    }
                }
            }
        }
        for peer in &package.peers {
            // An optional peer is installed only when something else keeps
            // its provider; the edge goes with a left-out provider.
            if peer.optional {
                continue;
            }
            if let Some(next_idx) = traversal.peer(package, peer) {
                let child = &packages[next_idx];
                reached.reach(
                    next_idx,
                    child.optional && child.optional_dependencies.is_none(),
                );
            }
        }
    }
    keep_closure
}

/// What [`required_closure`] has reached so far.
struct Reached<'a> {
    keep_closure: &'a mut Vec<bool>,
    /// Packages a required edge kept although they are optional, which keep
    /// every dependency when their own slots aren't recorded.
    promote_children: &'a mut Vec<bool>,
    queue: &'a mut VecDeque<usize>,
}

impl Reached<'_> {
    fn reach(&mut self, idx: usize, promote: bool) {
        if promote && !self.promote_children[idx] {
            self.promote_children[idx] = true;
            self.keep_closure[idx] = true;
            self.queue.push_back(idx);
        } else if !self.keep_closure[idx] {
            self.keep_closure[idx] = true;
            self.queue.push_back(idx);
        }
    }
}

/// A required package that can't run on this OS or CPU, reported as the
/// resolver reports one, so a `--json` consumer sees one failure whichever
/// install path found it.
pub(super) fn platform_incompatible_error(name: &str, version: &str) -> LpmError {
    platform_incompatible_error_with_parent(name, version, None)
}

fn platform_incompatible_error_with_parent(
    name: &str,
    version: &str,
    required_by: Option<String>,
) -> LpmError {
    LpmError::Resolution(Box::new(lpm_common::ResolutionErrorContext {
        package: name.to_owned(),
        requested: version.to_owned(),
        dependency: name.to_owned(),
        required_by,
        kind: lpm_common::ResolutionFailureKind::PlatformIncompatible,
        reason: format!(
            "{name}@{version} is incompatible with this platform (pass --force to skip incompatible required platform packages)"
        ),
        available_versions: None,
        newest_version: None,
        derivation: None,
    }))
}

fn find_platform_package_requirer(
    packages: &[InstallPackage],
    target: &InstallPackage,
) -> Option<String> {
    if target.is_direct {
        return Some(match workspace_lockfile::active_importer_key() {
            Some(importer) if importer != "." => format!("{importer}/package.json"),
            _ => "root package.json".to_string(),
        });
    }
    let target_instance = target.instance_id;
    for candidate in packages {
        if candidate.optional {
            continue;
        }
        if let Some(id) = target_instance
            && candidate
                .dependency_targets
                .values()
                .any(|dep_id| *dep_id == id)
        {
            return Some(format!("{}@{}", candidate.name, candidate.version));
        }
        if candidate
            .dependencies
            .iter()
            .any(|(name, version)| name == &target.name && version == &target.version)
        {
            return Some(format!("{}@{}", candidate.name, candidate.version));
        }
        if let Some(id) = target_instance
            && candidate.peer_targets.iter().any(|(local, peer_id)| {
                *peer_id == id
                    && !candidate
                        .peers
                        .iter()
                        .any(|edge| edge.optional && edge.local_name == *local)
            })
        {
            return Some(format!("{}@{}", candidate.name, candidate.version));
        }
    }
    None
}

pub(super) fn filter_platform_packages(
    packages: &mut Vec<InstallPackage>,
) -> Result<usize, LpmError> {
    filter_platform_packages_for_install(packages, &[])
}

pub(super) fn filter_platform_packages_for_install(
    packages: &mut Vec<InstallPackage>,
    ambient_peer_installs: &[String],
) -> Result<usize, LpmError> {
    filter_platform_packages_for_install_with_force(packages, ambient_peer_installs, false, true)
}

pub(super) fn has_incompatible_platform_package(packages: &[InstallPackage]) -> bool {
    packages
        .iter()
        .any(|package| !package_platform_compatible(package))
}

pub(super) fn filter_platform_packages_for_install_with_force(
    packages: &mut Vec<InstallPackage>,
    ambient_peer_installs: &[String],
    force: bool,
    json_output: bool,
) -> Result<usize, LpmError> {
    let mut skipped: Option<Vec<bool>> = None;
    let mut skipped_count = 0usize;
    for (index, package) in packages.iter().enumerate() {
        if package_platform_compatible(package) {
            continue;
        }
        if !package.optional {
            if !force {
                let required_by = find_platform_package_requirer(packages, package);
                return Err(platform_incompatible_error_with_parent(
                    &package.name,
                    &package.version,
                    required_by,
                ));
            }
            if !json_output {
                let safe_name = lpm_common::sanitize_terminal_inline(&package.name);
                let safe_version = lpm_common::sanitize_terminal_inline(&package.version);
                output::warn(&format!(
                    "skipping incompatible required platform package {safe_name}@{safe_version} (--force)"
                ));
            }
        }
        skipped.get_or_insert_with(|| vec![false; packages.len()])[index] = true;
        skipped_count += 1;
    }
    if let Some(skipped) = skipped {
        prune_after_skipping(packages, &skipped, ambient_peer_installs);
    }
    Ok(skipped_count)
}

/// Return the subset of registry packages reachable from install roots without
/// traversing any optional package that carries a `node_engine` constraint, so
/// lockfile-replay overlap never prefetches potential engine-pruned orphans or
/// non-registry archives while `node --version` is being probed.
///
/// A required package stays in the slice even when it declares `engines.node`:
/// a mismatch either fails the install or only warns, never prunes it, so its
/// download is wasted at most on an install that fails anyway. The fresh
/// resolution and workspace replay prefetches skip such a package when its
/// engine doesn't match; this one starts before Node's version is known, and
/// its writes go only to the store, so it keeps it deliberately.
pub(super) fn engine_independent_registry_packages(
    packages: &[InstallPackage],
    ambient_peer_installs: &[String],
) -> Vec<InstallPackage> {
    let is_registry = |package: &InstallPackage| {
        matches!(
            package.source_kind(),
            Ok(lpm_lockfile::Source::Registry { .. })
        )
    };
    if !packages
        .iter()
        .any(|package| package.optional && package.node_engine.is_some())
    {
        let mut slice = Vec::with_capacity(packages.len());
        slice.extend(
            packages
                .iter()
                .filter(|package| is_registry(package))
                .cloned(),
        );
        return slice;
    }

    let traversal = PackageTraversalIndex::new(packages);
    let ambient_names: HashSet<&str> = ambient_peer_installs.iter().map(String::as_str).collect();
    let blocked = |package: &InstallPackage| package.optional && package.node_engine.is_some();
    let mut retained = vec![false; packages.len()];
    let mut queue = VecDeque::with_capacity(packages.len());
    for (idx, package) in packages.iter().enumerate() {
        if blocked(package) {
            continue;
        }
        let has_non_ambient_root_link = package.root_link_names.as_ref().is_some_and(|names| {
            names
                .iter()
                .any(|name| !ambient_names.contains(name.as_str()))
        });
        if (package.is_direct || (has_non_ambient_root_link && !package.optional)) && !retained[idx]
        {
            retained[idx] = true;
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        let package = &packages[idx];
        for (local, version) in &package.dependencies {
            if let Some(child_idx) = traversal.dependency(package, local, version)
                && !blocked(&packages[child_idx])
                && !retained[child_idx]
            {
                retained[child_idx] = true;
                queue.push_back(child_idx);
            }
        }
        for peer in package.peers.iter().filter(|peer| !peer.optional) {
            if let Some(child_idx) = traversal.peer(package, peer)
                && !blocked(&packages[child_idx])
                && !retained[child_idx]
            {
                retained[child_idx] = true;
                queue.push_back(child_idx);
            }
        }
    }

    let mut slice = Vec::with_capacity(retained.iter().filter(|kept| **kept).count());
    slice.extend(
        packages
            .iter()
            .enumerate()
            .filter(|(idx, package)| retained[*idx] && is_registry(package))
            .map(|(_, package)| package.clone()),
    );
    slice
}

/// Dependency engine checks running while the install downloads.
pub(super) struct DeferredEngineCheck {
    task: tokio::task::JoinHandle<Result<Vec<String>, LpmError>>,
}

impl DeferredEngineCheck {
    /// The warnings to report, or the mismatch that fails the install.
    pub(super) async fn verdict(self) -> Result<Vec<String>, LpmError> {
        self.task.await.map_err(|error| {
            LpmError::Internal(format!("dependency engine check failed: {error}"))
        })?
    }
}

/// When an install checks its dependencies' `engines.node` requirements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EngineCheckTiming {
    /// No check needs `node --version`, so it runs at once.
    Now,
    /// A mismatch can skip optional packages, so the check settles the fetch
    /// plan and first waits for `node --version`.
    AfterNodeProbe,
    /// No decision can change the fetch plan, so the check runs alongside the
    /// downloads, whose fetch writes only to the store: the verdict still
    /// precedes every change to the project.
    WhileDownloading,
}

pub(super) fn dependency_engine_check_timing(
    packages: &[InstallPackage],
    policy: &crate::engine_check::DependencyEnginePolicy,
    fetch_leaves_project_untouched: bool,
) -> EngineCheckTiming {
    let mut constrained = false;
    let mut optional_constrained = false;
    for package in packages
        .iter()
        .filter(|package| package.node_engine.is_some())
    {
        constrained = true;
        optional_constrained |= package.optional;
    }
    if !constrained || policy.node_resolution_is_ready() {
        EngineCheckTiming::Now
    } else if fetch_leaves_project_untouched
        && !(optional_constrained && policy.skips_optional_mismatches())
    {
        EngineCheckTiming::WhileDownloading
    } else {
        EngineCheckTiming::AfterNodeProbe
    }
}

/// Check dependency engines now, or start the checks alongside the downloads.
pub(super) fn filter_or_defer_dependency_engine_packages_for_install(
    packages: &mut Vec<InstallPackage>,
    policy: &std::sync::Arc<crate::engine_check::DependencyEnginePolicy>,
    timing: EngineCheckTiming,
    ambient_peer_installs: &[String],
) -> Result<Option<DeferredEngineCheck>, LpmError> {
    if timing != EngineCheckTiming::WhileDownloading {
        filter_dependency_engine_packages_for_install(packages, policy, ambient_peer_installs)?;
        return Ok(None);
    }
    let constrained = packages
        .iter()
        .filter_map(|package| {
            let required = package.node_engine.clone()?;
            Some((
                package.name.clone(),
                package.version.clone(),
                required,
                package.optional,
            ))
        })
        .collect::<Vec<_>>();
    let policy = std::sync::Arc::clone(policy);
    let task = tokio::task::spawn_blocking(move || {
        let mut warnings = Vec::new();
        for (name, version, required, optional) in constrained {
            match policy.decide_dependency(&name, &version, &required, optional)? {
                crate::engine_check::DependencyEngineDecision::Keep => {}
                crate::engine_check::DependencyEngineDecision::KeepWithWarning(warning) => {
                    warnings.push(warning);
                }
                crate::engine_check::DependencyEngineDecision::Skip(_) => {
                    return Err(LpmError::Internal(format!(
                        "dependency engine check skipped {name}@{version} after its download started"
                    )));
                }
            }
        }
        Ok(warnings)
    });
    Ok(Some(DeferredEngineCheck { task }))
}

pub(super) fn filter_dependency_engine_packages(
    packages: &mut Vec<InstallPackage>,
    policy: &crate::engine_check::DependencyEnginePolicy,
) -> Result<usize, LpmError> {
    filter_dependency_engine_packages_for_install(packages, policy, &[])
}

pub(super) fn filter_dependency_engine_packages_for_install(
    packages: &mut Vec<InstallPackage>,
    policy: &crate::engine_check::DependencyEnginePolicy,
    ambient_peer_installs: &[String],
) -> Result<usize, LpmError> {
    let mut skipped: Option<Vec<bool>> = None;
    let mut skipped_count = 0usize;
    for (index, package) in packages.iter().enumerate() {
        let Some(required) = package.node_engine.as_deref() else {
            continue;
        };
        if !policy.enforce_dependency(
            &package.name,
            &package.version,
            required,
            package.optional,
        )? {
            skipped.get_or_insert_with(|| vec![false; packages.len()])[index] = true;
            skipped_count += 1;
        }
    }
    if let Some(skipped) = skipped {
        prune_after_skipping(packages, &skipped, ambient_peer_installs);
    }
    Ok(skipped_count)
}

/// Like [`filter_dependency_engine_packages_for_install`], but uses
/// [`crate::engine_check::DependencyEnginePolicy::decide_dependency`] so
/// background workspace prefetch never prints duplicate `engines.node` warnings.
pub(super) fn filter_dependency_engine_packages_silent(
    packages: &mut Vec<InstallPackage>,
    policy: &crate::engine_check::DependencyEnginePolicy,
    ambient_peer_installs: &[String],
) -> Result<usize, LpmError> {
    if policy.is_engine_checks_disabled() {
        return Ok(0);
    }
    let mut skipped: Option<Vec<bool>> = None;
    let mut skipped_count = 0usize;
    for (index, package) in packages.iter().enumerate() {
        let Some(required) = package.node_engine.as_deref() else {
            continue;
        };
        match policy.decide_dependency(
            &package.name,
            &package.version,
            required,
            package.optional,
        )? {
            crate::engine_check::DependencyEngineDecision::Keep
            | crate::engine_check::DependencyEngineDecision::KeepWithWarning(_) => {}
            crate::engine_check::DependencyEngineDecision::Skip(_) => {
                skipped.get_or_insert_with(|| vec![false; packages.len()])[index] = true;
                skipped_count += 1;
            }
        }
    }
    if let Some(skipped) = skipped {
        prune_after_skipping(packages, &skipped, ambient_peer_installs);
    }
    Ok(skipped_count)
}

/// Like [`filter_dependency_engine_packages_for_install`], but returns
/// `KeepWithWarning` and `Skip` messages to the caller instead of emitting
/// them immediately so consolidated warm replay can emit them identically to
/// serial per-target replay only after committing to the consolidated path.
pub(super) fn filter_dependency_engine_packages_collecting(
    packages: &mut Vec<InstallPackage>,
    policy: &crate::engine_check::DependencyEnginePolicy,
    ambient_peer_installs: &[String],
) -> Result<(usize, Vec<crate::engine_check::DependencyEngineWarning>), LpmError> {
    let mut skipped: Option<Vec<bool>> = None;
    let mut skipped_count = 0usize;
    let mut warnings = Vec::new();
    for (index, package) in packages.iter().enumerate() {
        let Some(required) = package.node_engine.as_deref() else {
            continue;
        };
        match policy.decide_dependency(
            &package.name,
            &package.version,
            required,
            package.optional,
        )? {
            crate::engine_check::DependencyEngineDecision::Keep => {}
            crate::engine_check::DependencyEngineDecision::KeepWithWarning(warning) => {
                warnings.push(crate::engine_check::DependencyEngineWarning::Mismatch(
                    warning,
                ));
            }
            crate::engine_check::DependencyEngineDecision::Skip(warning) => {
                warnings.push(crate::engine_check::DependencyEngineWarning::Skipped(
                    warning,
                ));
                skipped.get_or_insert_with(|| vec![false; packages.len()])[index] = true;
                skipped_count += 1;
            }
        }
    }
    if let Some(skipped) = skipped {
        prune_after_skipping(packages, &skipped, ambient_peer_installs);
    }
    Ok((skipped_count, warnings))
}

pub(super) fn lockfile_satisfies_fast_path_with_packages(
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&lpm_lockfile::LockedPackage],
    input: LockfileReplayInput<'_>,
) -> bool {
    lockfile_satisfies_fast_path_with_rows_and_optional_roots(
        lockfile,
        &LockedRows::indexed(packages),
        &HashSet::new(),
        input,
    )
}

fn lockfile_satisfies_fast_path_with_rows_and_optional_roots(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    optional_root_names: &HashSet<String>,
    input: LockfileReplayInput<'_>,
) -> bool {
    let mut local_index =
        LocalSourceReplayIndex::new(input.lockfile_dir, input.deps, input.workspace)
            .with_local_rows(rows.packages);
    lockfile_satisfies_fast_path_with_index(
        lockfile,
        rows,
        optional_root_names,
        input,
        &mut local_index,
    )
    .is_some_and(|deferred| deferred.is_empty())
}

/// The rows among `packages` that the edges of a `link:` row reach,
/// directly or through other rows, by instance.
fn rows_link_rows_reach(
    packages: &[&lpm_lockfile::LockedPackage],
) -> HashSet<lpm_common::PackageInstanceId> {
    let is_link = |package: &lpm_lockfile::LockedPackage| {
        package
            .source
            .as_deref()
            .is_some_and(|source| source.starts_with("link+"))
    };
    let targets = |package: &lpm_lockfile::LockedPackage| {
        package
            .dependency_targets
            .values()
            .chain(package.peer_targets.values())
            .copied()
            .collect::<Vec<_>>()
    };
    let mut queue = packages
        .iter()
        .filter(|package| is_link(package))
        .flat_map(|package| targets(package))
        .collect::<VecDeque<_>>();
    if queue.is_empty() {
        return HashSet::new();
    }
    let by_instance = packages
        .iter()
        .filter_map(|package| Some((package.instance_id?, *package)))
        .collect::<HashMap<_, _>>();
    let mut reached = HashSet::new();
    while let Some(instance) = queue.pop_front() {
        let Some(package) = by_instance.get(&instance) else {
            continue;
        };
        // A link row reached so is the folder's own too; its own edges are
        // its folder's.
        if !reached.insert(instance) || is_link(package) {
            continue;
        }
        queue.extend(targets(package));
    }
    reached
}

fn source_is_non_loopback_http(source: &str) -> bool {
    let url_str = if source.starts_with("http://") {
        source
    } else if let Some((_, rest)) = source.split_once("+http://") {
        return reqwest::Url::parse(&format!("http://{rest}"))
            .ok()
            .is_none_or(|parsed| !is_loopback_url(&parsed));
    } else {
        return false;
    };
    reqwest::Url::parse(url_str)
        .ok()
        .is_none_or(|parsed| !is_loopback_url(&parsed))
}

fn is_loopback_url(parsed: &reqwest::Url) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn count_non_loopback_http_sources(packages: &[&lpm_lockfile::LockedPackage]) -> usize {
    packages
        .iter()
        .filter(|package| {
            package
                .source
                .as_deref()
                .is_some_and(source_is_non_loopback_http)
        })
        .count()
}

/// Whether the lockfile's rows may replay: `None` when they may not, or
/// the rows a `link:` row's edges reach that only that leaves unrefused,
/// by instance. A linked folder installs its own dependencies, so the
/// replay leaves those rows out, and refuses them only if they stay.
fn lockfile_satisfies_fast_path_with_index(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    optional_root_names: &HashSet<String>,
    input: LockfileReplayInput<'_>,
    local_index: &mut LocalSourceReplayIndex<'_>,
) -> Option<Vec<lpm_common::PackageInstanceId>> {
    let packages = rows.packages;
    let LockfileReplayInput {
        lockfile_dir,
        deps,
        catalog_resolutions,
        workspace: _,
        registry_source,
        policy,
    } = input;
    if lockfile.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        if policy.emit_warnings {
            tracing::debug!(
                "legacy lockfile has no exact package-instance graph; fresh resolution required"
            );
        }
        return None;
    }
    if policy.emit_warnings {
        let insecure_count = count_non_loopback_http_sources(packages);
        if insecure_count > 0 {
            tracing::warn!(
                insecure_count,
                "lpm.lock contains {insecure_count} package(s) with unencrypted http:// sources; \
                 re-installs honour these without re-prompting. Re-resolve the affected entries \
                 against an https:// mirror to remove the unencrypted source from the lockfile.",
            );
        }
    }

    let link_reached = rows_link_rows_reach(packages);
    let mut deferred = Vec::new();
    for &package in packages {
        if let Some(source) = package.source.as_deref()
            && !lpm_lockfile::is_safe_source(source)
        {
            match local_index.allows_package(package) {
                PackageReplayDecision::Allowed => {
                    if policy.emit_warnings {
                        let safe_source = lpm_lockfile::safe_source_identity(source);
                        tracing::debug!(
                            "package {}@{} validated non-registry source {} for lockfile replay",
                            package.name,
                            package.version,
                            safe_source
                        );
                    }
                    continue;
                }
                PackageReplayDecision::RejectedUnsafe
                    if policy.accept_unsafe_sources && !is_mutable_local_source(package) =>
                {
                    if policy.emit_warnings {
                        let safe_source = lpm_lockfile::safe_source_identity(source);
                        tracing::debug!(
                            "package {}@{} validated non-registry source {} for lockfile replay",
                            package.name,
                            package.version,
                            safe_source
                        );
                    }
                    continue;
                }
                PackageReplayDecision::RejectedUnbundledArchive => {
                    if policy.emit_warnings {
                        warn_unsafe_replay_source(&package.name, &package.version, source);
                    }
                    return None;
                }
                PackageReplayDecision::RejectedUnsafe => {}
            }
            if let Some(instance) = package.instance_id
                && link_reached.contains(&instance)
            {
                deferred.push(instance);
                continue;
            }
            if policy.emit_warnings {
                warn_unsafe_replay_source(&package.name, &package.version, source);
            }
            return None;
        }
        if !policy.accept_unsafe_sources
            && !locked_registry_source_matches_active_route(package, registry_source)
        {
            if policy.emit_warnings {
                tracing::debug!(
                    "package {}@{} registry source does not match the active route",
                    package.name,
                    package.version
                );
            }
            return None;
        }
    }

    locked_catalogs_and_roots_match_manifest_with_index(
        lockfile,
        rows,
        LockedManifest {
            deps,
            catalog_resolutions,
            optional_root_names,
        },
        lockfile_dir,
        policy.emit_warnings,
        Some(local_index),
    )
    .then_some(deferred)
}

fn warn_unsafe_replay_source(name: &str, version: &str, source: &str) {
    tracing::warn!(
        "package {name}@{version} cannot use lockfile fast path for source {}",
        lpm_lockfile::safe_source_identity(source)
    );
}

/// The manifest side of a lockfile replay: dependency specs with `catalog:`
/// references resolved, the catalog resolutions behind them, and the roots
/// that may be missing.
#[derive(Clone, Copy)]
pub(super) struct LockedManifest<'a> {
    pub(super) deps: &'a HashMap<String, String>,
    pub(super) catalog_resolutions: CatalogResolutions<'a>,
    pub(super) optional_root_names: &'a HashSet<String>,
}

/// Whether the lockfile's catalog snapshot matches the manifest's catalog
/// resolutions and every dependency resolves, through the lockfile's root
/// records, to a locked instance its requested range and source accept, as
/// replaying the lockfile requires.
pub(super) fn locked_catalogs_and_roots_match_manifest(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    manifest: LockedManifest<'_>,
    lockfile_dir: &Path,
    emit_warnings: bool,
) -> bool {
    locked_catalogs_and_roots_match_manifest_with_index(
        lockfile,
        rows,
        manifest,
        lockfile_dir,
        emit_warnings,
        None,
    )
}

fn locked_catalogs_and_roots_match_manifest_with_index(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    manifest: LockedManifest<'_>,
    lockfile_dir: &Path,
    emit_warnings: bool,
    local_index: Option<&mut LocalSourceReplayIndex<'_>>,
) -> bool {
    if !lockfile_catalog_snapshots_match_rows(
        lockfile,
        rows,
        manifest.deps,
        manifest.catalog_resolutions,
        manifest.optional_root_names,
    ) {
        if emit_warnings {
            tracing::debug!("catalog snapshot drift detected — invalidating lockfile fast path");
        }
        return false;
    }
    locked_roots_satisfy_manifest(
        lockfile,
        rows,
        manifest.deps,
        manifest.optional_root_names,
        lockfile_dir,
        emit_warnings,
        local_index,
    )
}

fn locked_roots_satisfy_manifest(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    deps: &HashMap<String, String>,
    optional_root_names: &HashSet<String>,
    lockfile_dir: &Path,
    emit_warnings: bool,
    mut local_index: Option<&mut LocalSourceReplayIndex<'_>>,
) -> bool {
    for (local, requested_spec) in deps {
        let target = lockfile
            .root_aliases
            .get(local)
            .map_or(local.as_str(), String::as_str);
        let selected =
            select_locked_root_package_from_rows(lockfile, rows, local, target, requested_spec);
        let matches = selected.is_some_and(|package| {
            override_workspace_root_matches(
                lockfile,
                local,
                &package.name,
                &package.version,
                package.source.as_deref(),
            ) || match local_index.as_deref_mut() {
                Some(index) => index.source_identity_matches(package, requested_spec),
                None => locked_source_identity_matches_requested_spec(
                    package,
                    requested_spec,
                    lockfile_dir,
                ),
            }
        });
        if !matches && !optional_root_names.contains(local) {
            if emit_warnings {
                tracing::debug!(
                    "lockfile miss: {local} (resolved target {target}) not found, re-resolving"
                );
            }
            return false;
        }
    }
    true
}

pub(super) fn locked_registry_source_matches_active_route(
    package: &lpm_lockfile::LockedPackage,
    registry_source: RegistrySourceContext<'_>,
) -> bool {
    let expected = registry_source_url_for(
        &package.name,
        registry_source.route_table,
        registry_source.registry_client,
    );
    locked_registry_source_matches_url(package, &expected)
}

fn sanitize_registry_url_for_diagnostic(raw: &str) -> String {
    lpm_common::safe_url_origin(raw.trim())
}

fn diagnose_frozen_registry_route_mismatch(input: &LockfileSelectionInput<'_>) -> Option<LpmError> {
    let lockfile = workspace_lockfile::read_full_shared(input.lockfile_path).ok()?;
    if lockfile.metadata.lockfile_version < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        return None;
    }
    let packages: Vec<&lpm_lockfile::LockedPackage> = lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .collect();
    let rows = LockedRows::indexed(&packages);
    let lockfile_dir = input.lockfile_path.parent().unwrap_or(Path::new("."));
    if !locked_catalogs_and_roots_match_manifest(
        &lockfile,
        &rows,
        LockedManifest {
            deps: input.deps,
            catalog_resolutions: input.catalog_resolutions,
            optional_root_names: input.optional_root_names,
        },
        lockfile_dir,
        false,
    ) {
        return None;
    }

    let registry_source = RegistrySourceContext {
        route_table: input.route_table,
        registry_client: input.client,
    };
    let mut first_mismatch: Option<(String, String, String)> = None;
    let mut mismatch_count: usize = 0;
    for &package in &packages {
        if locked_registry_source_matches_active_route(package, registry_source) {
            continue;
        }
        let locked_raw = match package.source_kind() {
            Some(Ok(lpm_lockfile::Source::Registry { url })) => url,
            None => lpm_common::NPM_REGISTRY_URL.to_string(),
            _ => continue,
        };
        mismatch_count += 1;
        if first_mismatch.is_none() {
            let active_raw =
                registry_source_url_for(&package.name, input.route_table, input.client);
            first_mismatch = Some((
                format!("{}@{}", package.name, package.version),
                sanitize_registry_url_for_diagnostic(&locked_raw),
                sanitize_registry_url_for_diagnostic(&active_raw),
            ));
        }
    }

    let (package_label, locked_origin, active_origin) = first_mismatch?;
    let extra_suffix = if mismatch_count > 1 {
        format!(" (+{} more)", mismatch_count - 1)
    } else {
        String::new()
    };
    let same_origin_note = if locked_origin == active_origin {
        " (different registry path on the same origin)"
    } else {
        ""
    };
    Some(LpmError::Lockfile(format!(
        "Frozen lockfile mismatch\n  lockfile    lpm.lock\n  package     {package_label}{extra_suffix}\n  locked      {locked_origin}\n  active      {active_origin}{same_origin_note}\n  reason      locked registry route does not match the active registry configuration\n  hint        configure .npmrc or NPM_CONFIG_REGISTRY to match lpm.lock, or run `lpm install` to update lpm.lock for the active registry"
    )))
}

pub(super) fn locked_registry_source_matches_url(
    package: &lpm_lockfile::LockedPackage,
    expected: &str,
) -> bool {
    match package.source_kind() {
        Some(Ok(lpm_lockfile::Source::Registry { url })) => {
            registry_base_urls_match(&url, expected)
        }
        None => registry_base_urls_match(expected, "https://registry.npmjs.org"),
        Some(Ok(_)) | Some(Err(_)) => true,
    }
}

pub(super) fn registry_base_urls_match(left: &str, right: &str) -> bool {
    if left == right && is_simple_http_url(left) {
        return true;
    }
    let (Ok(left), Ok(right)) = (reqwest::Url::parse(left), reqwest::Url::parse(right)) else {
        return false;
    };
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
        && left.path().trim_end_matches('/') == right.path().trim_end_matches('/')
        && left.query() == right.query()
        && left.fragment() == right.fragment()
}

fn is_simple_http_url(value: &str) -> bool {
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"));
    let Some(rest) = rest else {
        return false;
    };
    if rest.bytes().any(|byte| {
        !byte.is_ascii()
            || byte.is_ascii_whitespace()
            || byte.is_ascii_control()
            || matches!(byte, b'@' | b'?' | b'#' | b'\\' | b'[' | b']')
    }) {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    match port {
        Some(port) => {
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        }
        None => true,
    }
}

#[derive(Clone, Copy)]
pub(super) struct LockfileReplayPolicy {
    pub(super) accept_unsafe_sources: bool,
    pub(super) emit_warnings: bool,
}

#[derive(Clone, Copy)]
pub(super) struct LockfileReplayInput<'a> {
    pub(super) lockfile_dir: &'a Path,
    pub(super) deps: &'a HashMap<String, String>,
    pub(super) catalog_resolutions: CatalogResolutions<'a>,
    pub(super) workspace: Option<&'a lpm_workspace::Workspace>,
    pub(super) registry_source: RegistrySourceContext<'a>,
    pub(super) policy: LockfileReplayPolicy,
}

/// Per-pass lazy index used during lockfile replay validation so local
/// `file:`/`link:`/`tarball+file:` verification runs in `O(L)` instead of
/// repeating workspace canonicalization, BFS reachability, and manifest parses
/// for every locked local package.
struct LocalSourceReplayIndex<'a> {
    lockfile_dir: &'a Path,
    deps: &'a HashMap<String, String>,
    workspace: Option<&'a lpm_workspace::Workspace>,
    workspace_canonical_sources: Option<HashSet<PathBuf>>,
    discovered_workspace_identities: Option<HashSet<(PathBuf, String, String)>>,
    direct_local_sources: Option<LocalFolders>,
    reachable_local_sources: Option<LocalFolders>,
    manifest_semantics: HashMap<PathBuf, Option<LocalManifestSemantics>>,
    linked_manifests: LinkedManifestCache,
    canonical_paths: HashMap<String, Option<PathBuf>>,
    verified_local_archives: HashMap<PathBuf, (u64, std::time::SystemTime)>,
    source_specs: HashMap<PathBuf, Vec<SourceDep>>,
    /// The lockfile's own directory and link rows, relative to it.
    local_row_sources: Vec<String>,
    /// Whether cold remote tarball rows with empty dependencies may proceed to
    /// post-fetch validation (true on initial online/frozen/offline replay;
    /// false on the bounded retry after a mutable cold replay discovered
    /// unbundled dependencies so fresh resolution always runs).
    allow_cold_unverified_empty_tarball: bool,
    overrides: Option<&'a lpm_resolver::OverrideSet>,
    auto_install_peers: bool,
    store_context: Option<(&'a lpm_common::LpmRoot, lpm_store::StoreVersion)>,
    unverified_empty_deps_remote_tarballs: HashSet<String>,
}

struct AuthorizedLocalOverrides {
    override_set: OverrideSet,
    targets: Vec<LocalOverrideTarget>,
}

impl Default for AuthorizedLocalOverrides {
    fn default() -> Self {
        Self {
            override_set: OverrideSet::empty(),
            targets: Vec::new(),
        }
    }
}

fn collect_authorized_local_overrides(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> AuthorizedLocalOverrides {
    let owned_ws = if workspace.is_none() {
        lpm_workspace::discover_workspace(project_dir)
            .ok()
            .flatten()
    } else {
        None
    };
    let ws = workspace.or(owned_ws.as_ref());

    let canonical_project_dir =
        crate::workspace_discovery_cache::canonicalize_cached(project_dir).ok();

    let borrowed_member_pkg = ws.and_then(|ws| {
        if canonical_project_dir
            .as_ref()
            .zip(
                crate::workspace_discovery_cache::canonicalize_cached(&ws.root)
                    .ok()
                    .as_ref(),
            )
            .is_some_and(|(a, b)| a == b)
            || project_dir == ws.root
        {
            return Some(&ws.root_package);
        }
        ws.members
            .iter()
            .find(|m| {
                m.path == project_dir
                    || canonical_project_dir
                        .as_ref()
                        .zip(
                            crate::workspace_discovery_cache::canonicalize_cached(&m.path)
                                .ok()
                                .as_ref(),
                        )
                        .is_some_and(|(a, b)| a == b)
            })
            .map(|m| &m.package)
    });

    let owned_pkg = if borrowed_member_pkg.is_none() {
        let manifest_path = project_dir.join("package.json");
        if manifest_path.is_file() {
            lpm_workspace::read_package_json(&manifest_path)
                .ok()
                .map(|mut pkg| {
                    let _ = lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
                        project_dir,
                        &mut pkg,
                    );
                    pkg
                })
        } else {
            None
        }
    } else {
        None
    };

    let Some(pkg) = borrowed_member_pkg.or(owned_pkg.as_ref()) else {
        return AuthorizedLocalOverrides::default();
    };
    let workspace_root = ws.map(|ws| &ws.root_package);
    let mut catalog_resolutions = Vec::new();
    prepare_override_resolution_state_uncached(
        OverrideResolutionInput {
            package: pkg,
            workspace_root,
            workspace: ws,
            project_dir: Some(project_dir),
            catalog_resolutions: &mut catalog_resolutions,
        },
        false,
        false,
    )
    .map(|state| AuthorizedLocalOverrides {
        override_set: state.override_set,
        targets: state.local_override_targets,
    })
    .unwrap_or_default()
}

fn is_authorized_local_override_edge(
    pkg: &InstallPackage,
    parent: &InstallPackage,
    local_name: &str,
    is_peer: bool,
    project_dir: &Path,
    authorized: &AuthorizedLocalOverrides,
) -> bool {
    if authorized.targets.is_empty() {
        return false;
    }
    let Ok(parsed) = lpm_lockfile::Source::parse(&pkg.source) else {
        return false;
    };
    let (is_link, rel) = match parsed {
        lpm_lockfile::Source::Link { path } => (true, path),
        lpm_lockfile::Source::Directory { path } => (false, path),
        _ => return false,
    };
    let candidate = if Path::new(&rel).is_absolute() {
        PathBuf::from(&rel)
    } else {
        project_dir.join(&rel)
    };
    let Ok(canonical) = crate::workspace_discovery_cache::canonicalize_cached(&candidate) else {
        return false;
    };
    let parent_version = lpm_resolver::NpmVersion::parse(&parent.version).ok();
    let declared_name = if is_peer {
        parent
            .peers
            .iter()
            .find(|p| p.local_name == local_name)
            .map_or(local_name, |p| p.target_name.as_str())
    } else {
        parent
            .aliases
            .get(local_name)
            .map_or(local_name, String::as_str)
    };
    authorized.targets.iter().any(|target| {
        if target.is_link != is_link
            || target.dir != canonical
            || target.name != pkg.name
            || target.version != pkg.version
        {
            return false;
        }
        let Some(selector) = target.selector.as_ref() else {
            return false;
        };
        let selector_target = selector.target_name();
        let target_matches = if selector_target == target.name {
            declared_name == selector_target
        } else {
            local_name == selector_target && declared_name == target.name
        };
        if !target_matches {
            return false;
        }
        authorized.override_set.local_override_entry_can_win(
            target.source,
            &target.selector_key,
            selector_target,
            Some(parent.name.as_str()),
            parent_version.as_ref(),
            None,
        )
    })
}

/// What a lockfile replay's checks of its local sources read, for the
/// install that replays it.
struct ReplayIndexParts {
    verified_local_archives: HashMap<PathBuf, (u64, std::time::SystemTime)>,
    linked_manifests: LinkedManifestCache,
    source_specs: HashMap<PathBuf, Vec<SourceDep>>,
    unverified_empty_deps_remote_tarballs: HashSet<String>,
}

impl<'a> LocalSourceReplayIndex<'a> {
    fn new(
        lockfile_dir: &'a Path,
        deps: &'a HashMap<String, String>,
        workspace: Option<&'a lpm_workspace::Workspace>,
    ) -> Self {
        Self {
            lockfile_dir,
            deps,
            workspace,
            workspace_canonical_sources: None,
            discovered_workspace_identities: None,
            direct_local_sources: None,
            reachable_local_sources: None,
            manifest_semantics: HashMap::new(),
            linked_manifests: LinkedManifestCache::default(),
            canonical_paths: HashMap::new(),
            verified_local_archives: HashMap::new(),
            source_specs: HashMap::new(),
            local_row_sources: Vec::new(),
            allow_cold_unverified_empty_tarball: true,
            overrides: None,
            auto_install_peers: true,
            store_context: None,
            unverified_empty_deps_remote_tarballs: HashSet::new(),
        }
    }

    fn with_cold_empty_tarball_replay(mut self, allow: bool) -> Self {
        self.allow_cold_unverified_empty_tarball = allow;
        self
    }

    fn with_overrides(mut self, overrides: Option<&'a lpm_resolver::OverrideSet>) -> Self {
        self.overrides = overrides;
        self
    }

    fn with_auto_install_peers(mut self, auto_install_peers: bool) -> Self {
        self.auto_install_peers = auto_install_peers;
        self
    }

    fn with_store_context(
        mut self,
        store_context: Option<(&'a lpm_common::LpmRoot, lpm_store::StoreVersion)>,
    ) -> Self {
        self.store_context = store_context;
        self
    }

    fn into_parts(self) -> ReplayIndexParts {
        ReplayIndexParts {
            verified_local_archives: self.verified_local_archives,
            linked_manifests: self.linked_manifests,
            source_specs: self.source_specs,
            unverified_empty_deps_remote_tarballs: self.unverified_empty_deps_remote_tarballs,
        }
    }

    /// Note the lockfile's directory and link rows, from whose workspace
    /// packages local sources are reachable.
    fn with_local_rows(mut self, packages: &[&lpm_lockfile::LockedPackage]) -> Self {
        self.local_row_sources = packages
            .iter()
            .filter_map(|package| match package.source_kind() {
                Some(Ok(
                    lpm_lockfile::Source::Directory { path } | lpm_lockfile::Source::Link { path },
                )) => Some(path),
                _ => None,
            })
            .collect();
        self
    }

    fn canonicalize_relative(&mut self, relative: &str) -> Option<PathBuf> {
        if let Some(cached) = self.canonical_paths.get(relative) {
            return cached.clone();
        }
        let resolved = self.lockfile_dir.join(relative).canonicalize().ok();
        self.canonical_paths
            .insert(relative.to_string(), resolved.clone());
        resolved
    }

    fn canonical_source_paths_match(&mut self, requested: &str, locked: &str) -> bool {
        let Some(requested_canonical) = self.canonicalize_relative(requested) else {
            return false;
        };
        let Some(locked_canonical) = self.canonicalize_relative(locked) else {
            return false;
        };
        requested_canonical == locked_canonical
    }

    fn source_identity_matches(
        &mut self,
        package: &lpm_lockfile::LockedPackage,
        requested_spec: &str,
    ) -> bool {
        let Ok(requested) = lpm_resolver::Specifier::parse(requested_spec) else {
            return false;
        };
        match (requested, package.source_kind()) {
            (
                lpm_resolver::Specifier::File { path },
                Some(Ok(lpm_lockfile::Source::Directory { path: locked_path })),
            ) => self.canonical_source_paths_match(&path, &locked_path),
            (
                lpm_resolver::Specifier::Link { path },
                Some(Ok(lpm_lockfile::Source::Link { path: locked_path })),
            ) => link_folder_paths_match(self.lockfile_dir, &path, &locked_path),
            (
                lpm_resolver::Specifier::Workspace(path),
                Some(Ok(lpm_lockfile::Source::Link { path: locked_path })),
            ) if lpm_workspace::workspace_relative_path(requested_spec).is_some() => {
                link_folder_paths_match(self.lockfile_dir, &path, &locked_path)
                    && link_target(&self.lockfile_dir.join(&path)).is_ok_and(|target| {
                        super::source_resolution::validate_workspace_relative_target(
                            self.lockfile_dir,
                            &package.name,
                            requested_spec,
                            &path,
                            target.path(),
                        )
                        .is_ok()
                    })
            }
            (
                lpm_resolver::Specifier::Workspace(path),
                Some(Ok(lpm_lockfile::Source::Directory { path: locked_path })),
            ) if lpm_workspace::workspace_relative_path(requested_spec).is_some() => {
                self.canonical_source_paths_match(&path, &locked_path)
                    && self.canonicalize_relative(&path).is_some_and(|canonical| {
                        super::source_resolution::validate_workspace_relative_target(
                            self.lockfile_dir,
                            &package.name,
                            requested_spec,
                            &path,
                            &canonical,
                        )
                        .is_ok()
                    })
            }
            (
                lpm_resolver::Specifier::File { path },
                Some(Ok(lpm_lockfile::Source::Tarball { url })),
            ) => url
                .strip_prefix("file:")
                .is_some_and(|locked_path| self.canonical_source_paths_match(&path, locked_path)),
            _ => locked_source_kind_matches_requested_spec(package, requested_spec),
        }
    }

    fn is_declared_workspace_source(
        &mut self,
        canonical_source: &Path,
        package_name: &str,
        package_version: &str,
    ) -> bool {
        if self
            .ensure_workspace_canonical_sources()
            .contains(canonical_source)
        {
            return true;
        }

        let lockfile_dir = self.lockfile_dir;
        let identities = self
            .discovered_workspace_identities
            .get_or_insert_with(|| build_declared_workspace_identities(lockfile_dir));
        identities.contains(&(
            canonical_source.to_path_buf(),
            package_name.to_string(),
            package_version.to_string(),
        ))
    }

    fn ensure_workspace_canonical_sources(&mut self) -> &HashSet<PathBuf> {
        let workspace = self.workspace;
        self.workspace_canonical_sources.get_or_insert_with(|| {
            let Some(workspace) = workspace else {
                return HashSet::new();
            };
            let mut set = HashSet::with_capacity(workspace.members.len() + 1);
            if let Ok(canonical_root) = workspace.root.canonicalize() {
                set.insert(canonical_root.clone());
                for member in &workspace.members {
                    if let Ok(relative) = member.path.strip_prefix(&workspace.root) {
                        set.insert(canonical_root.join(relative));
                    }
                }
            }
            set
        })
    }

    fn ensure_direct_local_sources(&mut self) -> &LocalFolders {
        if self.direct_local_sources.is_none() {
            let mut direct = LocalFolders::default();
            let deps = self.deps;
            for (name, specifier) in deps {
                if let Some(path) = lpm_resolver::specifier::local_file_specifier_path(specifier) {
                    if let Some(canonical) = self.canonicalize_relative(path) {
                        direct.copies.insert(canonical);
                    }
                } else if let Some(path) = specifier.strip_prefix("link:") {
                    if let Ok(target) = link_target(&self.lockfile_dir.join(path)) {
                        direct.links.insert(target.into_path());
                    }
                } else if let Some(path) = lpm_workspace::workspace_relative_path(specifier)
                    && let Ok(target) = link_target(&self.lockfile_dir.join(path))
                    && super::source_resolution::validate_workspace_relative_target(
                        self.lockfile_dir,
                        name,
                        specifier,
                        path,
                        target.path(),
                    )
                    .is_ok()
                {
                    direct.links.insert(target.into_path());
                }
            }
            for target in
                collect_authorized_local_overrides(self.lockfile_dir, self.workspace).targets
            {
                if target.is_link {
                    direct.links.insert(target.dir);
                } else {
                    direct.copies.insert(target.dir);
                }
            }
            self.direct_local_sources = Some(direct);
        }
        self.direct_local_sources
            .as_ref()
            .expect("direct_local_sources initialized immediately above")
    }

    /// The local folders the project's own `file:` dependencies reach, or
    /// those of a workspace package the lockfile installs for the project:
    /// the copied folders, whose own dependencies are walked, and the
    /// `link:` folders, whose dependencies are their own install's.
    fn ensure_reachable_local_sources(&mut self) -> &LocalFolders {
        if self.reachable_local_sources.is_none() {
            let mut queue: VecDeque<PathBuf> = self
                .ensure_direct_local_sources()
                .copies
                .iter()
                .cloned()
                .collect();
            let row_sources = std::mem::take(&mut self.local_row_sources);
            let row_dirs: Vec<PathBuf> = row_sources
                .iter()
                .filter_map(|path| self.canonicalize_relative(path))
                .collect();
            self.local_row_sources = row_sources;
            if !row_dirs.is_empty() {
                let lockfile_dir = self.lockfile_dir;
                let members = self.ensure_workspace_canonical_sources().clone();
                let discovered = self
                    .discovered_workspace_identities
                    .get_or_insert_with(|| build_declared_workspace_identities(lockfile_dir));
                queue.extend(row_dirs.into_iter().filter(|dir| {
                    members.contains(dir) || discovered.iter().any(|(path, _, _)| path == dir)
                }));
            }
            let mut reachable = LocalFolders::default();
            while let Some(source) = queue.pop_front() {
                if !reachable.copies.insert(source.clone()) {
                    continue;
                }
                let specs = match self.source_specs.entry(source.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let Ok(specs) = read_source_dep_specs(&source) else {
                            continue;
                        };
                        entry.insert(specs)
                    }
                };
                for spec in specs.iter() {
                    match spec.kind {
                        DepKind::FileDir => {
                            if let Some(path) =
                                lpm_resolver::specifier::local_file_specifier_path(&spec.raw_spec)
                                && let Ok(child) = source.join(path).canonicalize()
                                && !reachable.copies.contains(&child)
                            {
                                queue.push_back(child);
                            }
                        }
                        DepKind::Link => {
                            if let Some(path) = spec.raw_spec.strip_prefix("link:") {
                                if let Ok(target) = link_target(&source.join(path)) {
                                    reachable.links.insert(target.into_path());
                                }
                            } else if let Some(path) =
                                lpm_workspace::workspace_relative_path(&spec.raw_spec)
                                && let Ok(target) = link_target(&source.join(path))
                                && super::source_resolution::validate_workspace_relative_target(
                                    &source,
                                    &spec.local_name,
                                    &spec.raw_spec,
                                    path,
                                    target.path(),
                                )
                                .is_ok()
                            {
                                reachable.links.insert(target.into_path());
                            }
                        }
                        DepKind::Registry | DepKind::Workspace | DepKind::Git => {}
                    }
                }
            }
            self.reachable_local_sources = Some(reachable);
        }
        self.reachable_local_sources
            .as_ref()
            .expect("reachable_local_sources initialized immediately above")
    }

    /// Whether the folder at `canonical_source` still has the manifest
    /// `package` recorded: a workspace member's row (`member`) may record
    /// only what a project that links it relies on, read without its
    /// dependencies.
    fn local_manifest_matches_locked_package(
        &mut self,
        canonical_source: &Path,
        package: &lpm_lockfile::LockedPackage,
        member: bool,
    ) -> bool {
        let Some(recorded) = package.manifest_fingerprint.as_deref() else {
            return false;
        };
        if member
            && let Ok(Some(linked)) = self.linked_manifests.get(canonical_source, &package.name)
            && linked.name == package.name
            && linked.version == package.version
            && linked.fingerprint == recorded
        {
            return true;
        }
        let semantics = if let Some(cached) = self.manifest_semantics.get(canonical_source) {
            cached.as_ref()
        } else {
            let computed = read_local_manifest_semantics(canonical_source).ok();
            self.manifest_semantics
                .insert(canonical_source.to_path_buf(), computed);
            self.manifest_semantics
                .get(canonical_source)
                .and_then(Option::as_ref)
        };
        let Some(manifest) = semantics else {
            return false;
        };
        manifest.name == package.name
            && manifest.version == package.version
            && recorded == manifest.fingerprint
    }

    /// Whether the `link:` target `target` is still the folder `package`
    /// records: a folder that doesn't exist (yet) is linked as it is; one
    /// without a `package.json` records the unnamed fingerprint; one with a
    /// manifest records its identity and fingerprint, the linked one or, in
    /// a row an older LPM CLI wrote, the full one, or the unnamed one of a
    /// row locked before the manifest existed, which the replay reports
    /// (see [`leave_linked_members_bare`]).
    fn link_manifest_matches_locked_package(
        &mut self,
        target: &LinkFolder,
        package: &lpm_lockfile::LockedPackage,
    ) -> bool {
        let Some(recorded) = package.manifest_fingerprint.as_deref() else {
            return false;
        };
        let LinkFolder::Folder(folder) = target else {
            return true;
        };
        let unnamed = unnamed_link_fingerprint();
        match self.linked_manifests.get(folder, &package.name) {
            Err(()) => false,
            Ok(None) => recorded == unnamed,
            Ok(Some(linked)) => {
                recorded == unnamed
                    || (linked.name == package.name
                        && linked.version == package.version
                        && (recorded == linked.fingerprint
                            || read_local_manifest_semantics(folder)
                                .is_ok_and(|full| full.fingerprint == recorded)))
            }
        }
    }

    fn allows_package(&mut self, package: &lpm_lockfile::LockedPackage) -> PackageReplayDecision {
        if let Some(Ok(lpm_lockfile::Source::Tarball { url })) = package.source_kind() {
            if let Some(path) = url.strip_prefix("file:") {
                let declared = self
                    .deps
                    .values()
                    .any(|spec| self.source_identity_matches(package, spec));
                if !declared {
                    return PackageReplayDecision::RejectedUnsafe;
                }
                let archive = self.lockfile_dir.join(path);
                let Ok(metadata) = std::fs::metadata(&archive) else {
                    return PackageReplayDecision::RejectedUnsafe;
                };
                if !metadata.is_file() || metadata.len() > MAX_LOCAL_TARBALL_BYTES {
                    return PackageReplayDecision::RejectedUnsafe;
                }
                let verified = package.integrity.as_deref().is_some_and(|sri| {
                    lpm_common::Sri::parse(sri)
                        .is_ok_and(|integrity| integrity.verify_file(&archive).is_ok())
                });
                if verified
                    && let Some(canonical_archive) = self.canonicalize_relative(path)
                    && let Ok(modified) = metadata.modified()
                {
                    self.verified_local_archives
                        .insert(canonical_archive, (metadata.len(), modified));
                }
                return if verified {
                    PackageReplayDecision::Allowed
                } else {
                    PackageReplayDecision::RejectedUnsafe
                };
            }
            if !is_safe_remote_tarball_url(&url) {
                return PackageReplayDecision::RejectedUnsafe;
            }
            let declared = self
                .deps
                .values()
                .any(|spec| self.source_identity_matches(package, spec));
            if !declared {
                return PackageReplayDecision::RejectedUnsafe;
            }
            let Some(integrity) = package.integrity.as_deref().filter(|sri| {
                lpm_common::Sri::parse(sri)
                    .ok()
                    .and_then(|parsed| parsed.single_canonical().map(|_| ()))
                    .is_some()
            }) else {
                return PackageReplayDecision::RejectedUnsafe;
            };
            let is_optional_foreign_platform = package.optional
                && platform_meta_from_lockfile(package)
                    .is_some_and(|meta| !lpm_resolver::is_platform_compatible(&meta));
            if package.dependencies.is_empty()
                && package.peers.is_empty()
                && package.peer_edges.is_empty()
                && !is_optional_foreign_platform
            {
                match existing_extracted_tarball_dir(
                    &package.name,
                    &package.version,
                    integrity,
                    self.store_context,
                ) {
                    Some(existing_dir) => {
                        if super::source_resolution::archive_has_unbundled_dependencies(
                            &existing_dir,
                            self.overrides,
                            self.auto_install_peers,
                        ) {
                            return PackageReplayDecision::RejectedUnbundledArchive;
                        }
                    }
                    None if !self.allow_cold_unverified_empty_tarball => {
                        return PackageReplayDecision::RejectedUnbundledArchive;
                    }
                    None => {
                        let source = package.source.as_deref().unwrap_or(DEFAULT_REGISTRY_SOURCE);
                        self.unverified_empty_deps_remote_tarballs
                            .insert(format!("{}\0{}\0{source}", package.name, package.version));
                    }
                }
            }
            return PackageReplayDecision::Allowed;
        }
        let (source_path, link) = match package
            .source
            .as_deref()
            .and_then(|source| lpm_lockfile::Source::parse(source).ok())
        {
            Some(lpm_lockfile::Source::Directory { path }) => (path, false),
            Some(lpm_lockfile::Source::Link { path }) => (path, true),
            _ => return PackageReplayDecision::RejectedUnsafe,
        };
        if link {
            let Ok(target) = link_target(&self.lockfile_dir.join(&source_path)) else {
                return PackageReplayDecision::RejectedUnsafe;
            };
            let folder = target.path();
            let allowed_source = (matches!(target, LinkFolder::Folder(_))
                && self.is_declared_workspace_source(folder, &package.name, &package.version))
                || self.ensure_direct_local_sources().links.contains(folder)
                || self.ensure_reachable_local_sources().links.contains(folder);
            return if allowed_source && self.link_manifest_matches_locked_package(&target, package)
            {
                PackageReplayDecision::Allowed
            } else {
                PackageReplayDecision::RejectedUnsafe
            };
        }
        let Some(canonical_source) = self.canonicalize_relative(&source_path) else {
            return PackageReplayDecision::RejectedUnsafe;
        };
        if !canonical_source.is_dir() {
            return PackageReplayDecision::RejectedUnsafe;
        }

        let member =
            self.is_declared_workspace_source(&canonical_source, &package.name, &package.version);
        let allowed_source = member
            || self
                .ensure_direct_local_sources()
                .copies
                .contains(&canonical_source)
            || self
                .ensure_reachable_local_sources()
                .copies
                .contains(&canonical_source);
        if !allowed_source {
            return PackageReplayDecision::RejectedUnsafe;
        }

        if self.local_manifest_matches_locked_package(&canonical_source, package, member) {
            PackageReplayDecision::Allowed
        } else {
            PackageReplayDecision::RejectedUnsafe
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageReplayDecision {
    Allowed,
    RejectedUnsafe,
    RejectedUnbundledArchive,
}

/// Local folders a project declares or reaches, by canonical path (a
/// `link:` folder that doesn't exist yet by where it will be): the copied
/// ones apart from the linked ones, as a link and a copy of one folder are
/// different packages.
#[derive(Debug, Default)]
struct LocalFolders {
    copies: HashSet<PathBuf>,
    links: HashSet<PathBuf>,
}

#[cfg(test)]
pub(super) fn online_local_source_is_allowed(
    package: &lpm_lockfile::LockedPackage,
    lockfile_dir: &Path,
    deps: &HashMap<String, String>,
    workspace: Option<&lpm_workspace::Workspace>,
) -> bool {
    matches!(
        LocalSourceReplayIndex::new(lockfile_dir, deps, workspace).allows_package(package),
        PackageReplayDecision::Allowed
    )
}

#[cfg(test)]
pub(super) fn local_source_is_allowed_beside_rows(
    package: &lpm_lockfile::LockedPackage,
    rows: &[&lpm_lockfile::LockedPackage],
    lockfile_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> bool {
    matches!(
        LocalSourceReplayIndex::new(lockfile_dir, &HashMap::new(), workspace)
            .with_local_rows(rows)
            .allows_package(package),
        PackageReplayDecision::Allowed
    )
}

fn is_safe_remote_tarball_url(raw_url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    url.scheme() == "https" || (url.scheme() == "http" && lpm_common::is_loopback_host(host))
}

fn existing_extracted_tarball_dir(
    name: &str,
    version: &str,
    integrity: &str,
    store_context: Option<(&lpm_common::LpmRoot, lpm_store::StoreVersion)>,
) -> Option<PathBuf> {
    let env_root;
    let (lpm_root, store_version) = match store_context {
        Some((root, ver)) => (root, ver),
        None => {
            env_root = lpm_common::LpmRoot::from_env().ok()?;
            (&env_root, lpm_store::StoreVersion::from_env())
        }
    };
    if store_version.uses_virtual_store() {
        let store_v2 = if matches!(store_version, lpm_store::StoreVersion::V3) {
            lpm_store::v2::Store::from_lpm_root_v3(lpm_root)
        } else {
            lpm_store::v2::Store::from_lpm_root(lpm_root)
        };
        if let Ok(Some(dir)) = store_v2.reusable_object_dir_for_pin(name, version, integrity)
            && dir.join("package.json").is_file()
        {
            return Some(dir);
        }
    }
    let v1 = lpm_store::PackageStore::from_root(lpm_root);
    let v1_dir = v1.tarball_store_path(integrity).ok().or_else(|| {
        lpm_common::Sri::parse(integrity)
            .ok()
            .and_then(|parsed| parsed.single_canonical().map(|c| c.to_string()))
            .and_then(|single| v1.tarball_store_path(&single).ok())
    });
    if let Some(dir) = v1_dir
        && dir.join("package.json").is_file()
    {
        return Some(dir);
    }
    None
}

fn is_mutable_local_source(package: &lpm_lockfile::LockedPackage) -> bool {
    matches!(
        package.source_kind(),
        Some(Ok(
            lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
        ))
    )
}

#[cfg(test)]
pub(super) fn try_lockfile_fast_path(
    lockfile_path: &Path,
    deps: &HashMap<String, String>,
    catalog_resolutions: &[lpm_workspace::CatalogProtocolResolution],
    workspace: Option<&lpm_workspace::Workspace>,
    // — the URL-reuse gate needs the client to check
    // origin (`is_configured_origin`) and the shared `GateStats`
    // to bump mismatch counters. Both passed by ref; the fast
    // path runs synchronously so no Arc is needed here.
    client: &RegistryClient,
    gate_stats: &GateStats,
    // when `true`, the
    // `is_safe_source` check is downgraded from "skip fast path"
    // to "warn and accept" for non-registry sources. Online installs
    // MUST keep the safety gate strict because the fast-path bypasses
    // the integrity / URL-reuse re-checks that fresh resolve runs;
    // OFFLINE mode trusts the lockfile by definition, so a
    // `directory+`/`link+`/`tarball+local` entry is admissible. See
    // the offline lockfile invariant: previously, an offline
    // install of a project with a `file:` dep crashed with the
    // misleading "—offline requires a lockfile" message even when
    // the lockfile existed and was fresh, because `is_safe_source`
    // unconditionally rejected the lockfile entry.
    accept_unsafe_sources: bool,
) -> Option<LockfileFastPath> {
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    try_lockfile_fast_path_with_optional_roots(TryLockfileFastPathInput {
        lockfile_path,
        deps,
        optional_root_names: &HashSet::new(),
        catalog_resolutions: CatalogResolutions::new(
            catalog_resolutions,
            catalog_resolutions.len(),
        ),
        workspace,
        route_table: &route_table,
        client,
        gate_stats,
        accept_unsafe_sources,
        allow_cold_unverified_empty_tarball: true,
        overrides: None,
        auto_install_peers: true,
        store_context: None,
        linked_member_dirs: &|| Arc::new(HashSet::new()),
    })
}

#[derive(Clone, Copy)]
pub(super) struct TryLockfileFastPathInput<'a> {
    pub(super) lockfile_path: &'a Path,
    pub(super) deps: &'a HashMap<String, String>,
    pub(super) optional_root_names: &'a HashSet<String>,
    pub(super) catalog_resolutions: CatalogResolutions<'a>,
    pub(super) workspace: Option<&'a lpm_workspace::Workspace>,
    pub(super) route_table: &'a RouteTable,
    pub(super) client: &'a RegistryClient,
    pub(super) gate_stats: &'a GateStats,
    pub(super) accept_unsafe_sources: bool,
    pub(super) allow_cold_unverified_empty_tarball: bool,
    pub(super) overrides: Option<&'a lpm_resolver::OverrideSet>,
    pub(super) auto_install_peers: bool,
    pub(super) store_context: Option<(&'a lpm_common::LpmRoot, lpm_store::StoreVersion)>,
    /// Canonical directories of the workspace members the install links.
    pub(super) linked_member_dirs: LinkedMemberDirs<'a>,
}

/// The canonical directories of the workspace members an install links,
/// found only when a lockfile row is a local folder that could be one.
pub(super) type LinkedMemberDirs<'a> = &'a dyn Fn() -> Arc<HashSet<PathBuf>>;

pub(super) fn try_lockfile_fast_path_with_optional_roots(
    input: TryLockfileFastPathInput<'_>,
) -> Option<LockfileFastPath> {
    if !workspace_lockfile::exists(input.lockfile_path) {
        return None;
    }

    workspace_lockfile::with_package_rows(input.lockfile_path, |mut lockfile, package_rows| {
        try_lockfile_fast_path_from_rows(&mut lockfile, package_rows, input)
    })
    .ok()
    .flatten()
}

fn try_lockfile_fast_path_from_rows(
    lockfile: &mut Arc<lpm_lockfile::Lockfile>,
    package_rows: &[&lpm_lockfile::LockedPackage],
    input: TryLockfileFastPathInput<'_>,
) -> Option<LockfileFastPath> {
    let obsolete_binary_lockfile = obsolete_binary_lockfile_exists(input.lockfile_path);

    let rows = LockedRows::indexed(package_rows);
    let lockfile_dir = input.lockfile_path.parent()?;
    let mut local_index = LocalSourceReplayIndex::new(lockfile_dir, input.deps, input.workspace)
        .with_local_rows(package_rows)
        .with_cold_empty_tarball_replay(input.allow_cold_unverified_empty_tarball)
        .with_overrides(input.overrides)
        .with_auto_install_peers(input.auto_install_peers)
        .with_store_context(input.store_context);
    let refused_unless_left_out = lockfile_satisfies_fast_path_with_index(
        lockfile,
        &rows,
        input.optional_root_names,
        LockfileReplayInput {
            lockfile_dir,
            deps: input.deps,
            catalog_resolutions: input.catalog_resolutions,
            workspace: input.workspace,
            registry_source: RegistrySourceContext::new(input.route_table, input.client),
            policy: LockfileReplayPolicy {
                accept_unsafe_sources: input.accept_unsafe_sources,
                emit_warnings: true,
            },
        },
        &mut local_index,
    )?;
    let ReplayIndexParts {
        verified_local_archives,
        mut linked_manifests,
        source_specs: local_source_specs,
        unverified_empty_deps_remote_tarballs,
    } = local_index.into_parts();

    // Rebuild per-package root_link_names from root_aliases + deps,
    // using the same algorithm as `resolved_to_install_packages` so
    // the warm-install layout matches the fresh-install layout
    // byte-for-byte.
    //
    // Keep the raw source in this short-lived key to distinguish
    // same-version packages from different registries, tarballs, or
    // Git commits without allocating a hashed PackageKey per lookup.
    let mut root_link_map: HashMap<lpm_common::PackageInstanceId, Vec<String>> = HashMap::new();
    for (local, requested_spec) in input.deps {
        let target = lockfile
            .root_aliases
            .get(local)
            .cloned()
            .unwrap_or_else(|| local.clone());
        let Some(lp) =
            select_locked_root_package_from_rows(lockfile, &rows, local, &target, requested_spec)
        else {
            if input.optional_root_names.contains(local) {
                continue;
            }
            return None;
        };
        let selected = lpm_lockfile::LockedRootResolution {
            instance_id: lp.instance_id,
            package: lp.name.clone(),
            version: lp.version.clone(),
            source: lp.source.clone(),
        };
        root_link_map
            .entry(lp.instance_id?)
            .or_default()
            .push(local.clone());
        if !lockfile.root_resolutions.contains_key(local) {
            Arc::make_mut(lockfile)
                .root_resolutions
                .insert(local.clone(), selected);
        }
    }
    // surface lockfile-recorded ambient peer installs
    // (auto-installed peers from the cold resolve) at the project's
    // top-level `node_modules/<peer>/`. Without this, a warm install
    // from an older lockfile without peer tracking would skip
    // the auto-installed peer entirely (it's not in
    // `pkg.dependencies` so `deps.keys()` above never visits it),
    // leaving react-redux unable to resolve its `react` peer at
    // runtime. Mirrors the cold-resolve surface logic in
    // `resolved_to_install_packages` (install.rs:7942-7971).
    //
    // Dedup against `deps.keys()` matches the cold-resolve writer:
    // if the user later moves the auto-installed peer into their
    // `dependencies`, we don't want a double-link entry.
    let ambient_peer_installs = lockfile.ambient_peer_installs.clone();
    for ambient in &ambient_peer_installs {
        let lp = select_locked_ambient_root_package_from_rows(lockfile, package_rows, ambient)?;
        let selected = lpm_lockfile::LockedRootResolution {
            instance_id: lp.instance_id,
            package: lp.name.clone(),
            version: lp.version.clone(),
            source: lp.source.clone(),
        };
        let entry = root_link_map.entry(lp.instance_id?).or_default();
        if !entry.iter().any(|l| l == ambient) {
            entry.push(ambient.clone());
        }
        if !lockfile.root_resolutions.contains_key(ambient) {
            Arc::make_mut(lockfile)
                .root_resolutions
                .insert(ambient.clone(), selected);
        }
    }
    for locals in root_link_map.values_mut() {
        locals.sort();
    }

    // Convert locked packages to InstallPackage
    let mut packages: Vec<InstallPackage> = package_rows
        .iter()
        .copied()
        .map(|lp| {
            locked_package_to_install_package(
                lp,
                lockfile.metadata.lockfile_version,
                &root_link_map,
                input.deps,
                &ambient_peer_installs,
                RegistrySourceContext::new(input.route_table, input.client),
                input.gate_stats,
            )
        })
        .collect();

    let linked_member_copies = if packages
        .iter()
        .any(|package| package.local_folder_source_path().is_some())
    {
        leave_linked_members_bare(
            &mut packages,
            lockfile_dir,
            &(input.linked_member_dirs)(),
            &mut linked_manifests,
            &injected_member_roots(lockfile, &rows, input.deps, lockfile_dir),
        )
    } else {
        LinkedFolderCopies::default()
    };
    if !refused_unless_left_out.is_empty()
        && let Some(kept) = packages.iter().find(|package| {
            package
                .instance_id
                .is_some_and(|instance| refused_unless_left_out.contains(&instance))
        })
    {
        warn_unsafe_replay_source(&kept.name, &kept.version, &kept.source);
        return None;
    }

    Some(LockfileFastPath {
        packages,
        lockfile: Arc::clone(lockfile),
        obsolete_binary_lockfile,
        verified_local_archives,
        linked_member_copies,
        local_source_specs,
        unverified_empty_deps_remote_tarballs,
    })
}

/// The rows the lockfile's root resolutions name for the workspace members
/// the project at `project_dir` injects, by instance: a copy of such a
/// member is installed apart from the dependencies `deps` roots, and
/// roots what it reaches.
fn injected_member_roots(
    lockfile: &lpm_lockfile::Lockfile,
    rows: &LockedRows<'_, '_>,
    deps: &HashMap<String, String>,
    project_dir: &Path,
) -> HashSet<lpm_common::PackageInstanceId> {
    let mut undeclared = lockfile
        .root_resolutions
        .iter()
        .filter(|(name, _)| !deps.contains_key(*name))
        .filter_map(|(_, resolution)| resolution.instance_id)
        .peekable();
    if undeclared.peek().is_none() {
        return HashSet::new();
    }
    let copies = super::workspace::member_copy_folders(project_dir);
    if copies.is_empty() {
        return HashSet::new();
    }
    undeclared
        .filter(|instance| {
            rows.instance(*instance).is_some_and(|row| {
                let Some(Ok(lpm_lockfile::Source::Directory { path })) = row.source_kind() else {
                    return false;
                };
                project_dir
                    .join(path)
                    .canonicalize()
                    .is_ok_and(|folder| copies.all.contains(&folder))
            })
        })
        .collect()
}

pub(super) fn locked_package_to_install_package(
    lp: &lpm_lockfile::LockedPackage,
    lockfile_version: u32,
    root_link_map: &HashMap<lpm_common::PackageInstanceId, Vec<String>>,
    deps: &HashMap<String, String>,
    ambient_peer_installs: &[String],
    registry: RegistrySourceContext<'_>,
    gate_stats: &GateStats,
) -> InstallPackage {
    let is_lpm = lp.name.starts_with("@lpm.dev/");

    let dependencies: Vec<(String, String)> = lp
        .dependencies
        .iter()
        .filter_map(|dep_str| {
            dep_str
                .rfind('@')
                .map(|at| (dep_str[..at].to_string(), dep_str[at + 1..].to_string()))
        })
        .collect();

    let aliases: HashMap<String, String> = lp
        .alias_dependencies
        .iter()
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .collect();

    let peers = if lp.peer_edges.is_empty() {
        lp.peers
            .iter()
            .filter_map(|value| {
                value.rfind('@').map(|at| {
                    lpm_common::PeerEdge::registry(&value[..at], &value[..at], &value[at + 1..])
                })
            })
            .collect()
    } else {
        lp.peer_edges.clone()
    };

    let root_link_names = lp
        .instance_id
        .and_then(|instance_id| root_link_map.get(&instance_id).cloned());
    let is_direct = root_link_names.as_deref().is_some_and(|names| {
        names
            .iter()
            .any(|name| deps.contains_key(name) && !ambient_peer_installs.contains(name))
    });

    InstallPackage {
        instance_id: lp.instance_id,
        dependency_targets: lp
            .dependency_targets
            .iter()
            .map(|(local_name, target)| (local_name.clone(), *target))
            .collect(),
        peer_targets: lp
            .peer_targets
            .iter()
            .map(|(local_name, target)| (local_name.clone(), *target))
            .collect(),
        name: lp.name.clone(),
        version: lp.version.clone(),
        source: lp
            .source
            .clone()
            .unwrap_or_else(|| DEFAULT_REGISTRY_SOURCE.to_string()),
        dependencies,
        aliases,
        root_link_names,
        is_direct,
        is_lpm,
        optional_dependencies: recorded_optional_dependencies(lp, lockfile_version),
        peers,
        integrity: lp.integrity.clone(),
        unpacked_size: lp.unpacked_size,
        registry_signatures: install_registry_signatures(&lp.registry_signatures),
        registry_published_at: lp.registry_published_at.clone(),
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: platform_meta_from_lockfile(lp),
        node_engine: lp.node_engine.clone(),
        optional: lp.optional,
        tarball_url: match lp.source_kind() {
            Some(Ok(lpm_lockfile::Source::Git { url })) => github_archive_url(&url).ok(),
            Some(Ok(lpm_lockfile::Source::Tarball { url })) if !url.starts_with("file:") => {
                Some(url)
            }
            _ => lp.tarball.as_deref().and_then(|url| {
                if !lpm_lockfile::is_recordable_tarball_hint(url) {
                    gate_stats
                        .query_string
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                match lpm_registry::evaluate_cached_url_for_package(
                    url,
                    &lp.name,
                    registry.registry_client,
                    registry.route_table,
                ) {
                    GateDecision::Accepted => Some(url.to_string()),
                    GateDecision::RejectedScheme => {
                        gate_stats
                            .scheme_mismatch
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tracing::warn!(
                            "cached tarball URL for {}@{} has unsafe scheme; \
                         falling back to on-demand lookup",
                            lp.name,
                            lp.version,
                        );
                        None
                    }
                    GateDecision::RejectedShape => {
                        gate_stats
                            .shape_mismatch
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tracing::warn!(
                            "cached tarball URL for {}@{} failed shape check; \
                         falling back to on-demand lookup",
                            lp.name,
                            lp.version,
                        );
                        None
                    }
                    GateDecision::RejectedQuery => None,
                    GateDecision::RejectedOrigin => {
                        gate_stats
                            .origin_mismatch
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        None
                    }
                }
            }),
        },
        metadata_checked_for_tarball: false,
        manifest_fingerprint: lp.manifest_fingerprint.clone(),
    }
}

/// — rebuild the root-level alias map from `packages`
/// for lockfile persistence. Walks each package's `root_link_names`;
/// any local name that differs from the package's canonical name is
/// an alias declaration (e.g., `strip-ansi-cjs` on a `strip-ansi`
/// InstallPackage). Returns a `BTreeMap` so serialized TOML has
/// deterministic order across runs.
pub(super) fn root_aliases_for_lockfile(
    packages: &[InstallPackage],
    _deps: &HashMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    let mut aliases = std::collections::BTreeMap::new();
    for pkg in packages {
        if let Some(link_names) = &pkg.root_link_names {
            for local in link_names {
                if local != &pkg.name {
                    aliases.insert(local.clone(), pkg.name.clone());
                }
            }
        }
    }
    aliases
}

pub(super) fn root_resolutions_for_lockfile(
    packages: &[InstallPackage],
) -> lpm_lockfile::RootResolutions {
    let mut resolutions = lpm_lockfile::RootResolutions::new();
    for package in packages {
        let Some(link_names) = &package.root_link_names else {
            continue;
        };
        for local_name in link_names {
            resolutions.insert(
                local_name.clone(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: package.instance_id,
                    package: package.name.clone(),
                    version: package.version.clone(),
                    source: Some(package.source.clone()),
                },
            );
        }
    }
    resolutions
}

/// Read install hints from latest tags already present in the resolver cache.
/// Exact-version documents carry no latest tag and do not produce a hint.
pub(super) fn build_latest_versions(
    cache: &HashMap<lpm_resolver::CanonicalKey, std::sync::Arc<lpm_resolver::CachedPackageInfo>>,
) -> HashMap<String, String> {
    let mut out = HashMap::with_capacity(cache.len());
    for (key, info) in cache {
        let Some(latest) = &info.latest_version_hint else {
            continue;
        };
        let name = match key {
            lpm_resolver::CanonicalKey::Root => continue,
            lpm_resolver::CanonicalKey::Lpm { owner, name } => format!("@lpm.dev/{owner}.{name}"),
            lpm_resolver::CanonicalKey::Npm { name } => name.clone(),
        };
        out.insert(name, latest.to_string());
    }
    out
}

#[derive(Clone, Copy)]
pub(super) struct RegistrySourceContext<'a> {
    route_table: &'a RouteTable,
    registry_client: &'a RegistryClient,
}

impl<'a> RegistrySourceContext<'a> {
    pub(super) fn new(route_table: &'a RouteTable, registry_client: &'a RegistryClient) -> Self {
        Self {
            route_table,
            registry_client,
        }
    }
}

/// The optional slots `package` records that are still among its dependency
/// slots, for its lockfile row.
fn locked_optional_dependencies(package: &InstallPackage) -> Vec<String> {
    let Some(optional) = package
        .optional_dependencies
        .as_deref()
        .filter(|optional| !optional.is_empty())
    else {
        return Vec::new();
    };
    let has_slot = |local_name: &str| {
        if package.dependency_targets.len() == package.dependencies.len() {
            package.dependency_targets.contains_key(local_name)
        } else {
            package
                .dependencies
                .iter()
                .any(|(dependency, _)| dependency == local_name)
        }
    };
    optional
        .iter()
        .filter(|local_name| has_slot(local_name))
        .cloned()
        .collect()
}

/// What a lockfile row says about its optional dependency slots: all of them
/// from version 15; from version 14, those of a row that lists some, while a
/// row listing none may predate the record.
fn recorded_optional_dependencies(
    lp: &lpm_lockfile::LockedPackage,
    lockfile_version: u32,
) -> Option<Vec<String>> {
    recorded_optional_dependency_slots(lp, lockfile_version).map(<[String]>::to_vec)
}

/// [`recorded_optional_dependencies`], borrowed.
pub(super) fn recorded_optional_dependency_slots(
    lp: &lpm_lockfile::LockedPackage,
    lockfile_version: u32,
) -> Option<&[String]> {
    (lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES
        || lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
            && !lp.optional_dependencies.is_empty())
    .then_some(lp.optional_dependencies.as_slice())
}

/// Whether `packages` keep a row from an older lockfile, such as a root
/// provider's, that doesn't record which of its edges are optional: schema 14
/// keeps what the other rows record without claiming that row has none.
pub(super) fn keeps_a_row_without_recorded_optional_edges(packages: &[InstallPackage]) -> bool {
    packages.iter().any(|package| {
        package.optional_dependencies.is_none()
            && !(package.dependencies.is_empty() && package.peers.is_empty())
    })
}

/// The dependency slots of `resolved` its manifest declares optional, sorted.
fn resolved_optional_dependencies(resolved: &lpm_resolver::ResolvedPackage) -> Vec<String> {
    if resolved.optional_dependencies.is_empty() {
        return Vec::new();
    }
    let mut optional: Vec<String> = resolved
        .optional_dependencies
        .iter()
        .filter(|local_name| resolved.dependency_targets.contains_key(*local_name))
        .cloned()
        .collect();
    optional.sort_unstable();
    optional
}

fn resolved_optional_dependencies_owned(
    optional_dependencies: &mut HashSet<String>,
    dependency_targets: &HashMap<String, lpm_common::ResolutionNodeId>,
) -> Vec<String> {
    if optional_dependencies.is_empty() {
        return Vec::new();
    }
    let mut optional: Vec<String> = std::mem::take(optional_dependencies)
        .into_iter()
        .filter(|local_name| dependency_targets.contains_key(local_name))
        .collect();
    optional.sort_unstable();
    optional
}

/// Convert resolver output to InstallPackage list.
///
/// — the `root_aliases` map (from the resolver's
/// `ResolveResult`) is used to (1) compute `is_direct` for aliased
/// root deps whose canonical name does NOT appear in `deps.keys()`
/// (the pre- `deps.contains_key(&name)` missed these) and (2)
/// copy the per-package transitive alias map from
/// `ResolvedPackage.aliases`. Root-level `root_link_names` are
/// filled in later in the install pipeline, since they require
/// matching resolved versions against the root `deps` map.
///
/// `ambient_peer_installs` carries the canonical
/// names the resolver synthesized as ambient root-scoped installs to
/// satisfy unmet required peers (auto-install). They are NOT in
/// `deps` (the user's `package.json > dependencies`), but they MUST
/// surface at the project's top-level `node_modules/<name>/` so
/// runtime `require()` from peer-declaring consumers resolves
/// correctly. This function unions them with `deps.keys()` when
/// computing both `direct_target_names` (for `is_direct`/script
/// gating) and `root_link_map` (for top-level node_modules symlinks).
/// Ambient installs are NOT marked `is_direct = true` because they
/// aren't user-declared — they shouldn't trigger scripts that the
/// user didn't opt into. They DO get root-link entries so the
/// linker exposes them at the canonical module-resolution path.
pub(super) fn resolved_to_install_packages(
    resolved: &[ResolvedPackage],
    deps: &HashMap<String, String>,
    root_aliases: &HashMap<String, String>,
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    // (see function doc)
    ambient_peer_installs: &[String],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    // (reviewed) — supplied so the source string
    // reflects the actual registry the package was fetched from
    // (`.npmrc`-mapped private mirrors, etc.) rather than a
    // hardcoded npmjs.org. motivated source_id by URL for
    // exactly this reason; without route-awareness here, the type
    // system's granularity wasn't reaching the install pipeline.
    registry_source: RegistrySourceContext<'_>,
) -> Result<Vec<InstallPackage>, LpmError> {
    let mut packages = resolved_to_unfinalized_install_packages(
        resolved,
        deps,
        root_aliases,
        root_resolutions,
        ambient_peer_installs,
        resolver_cache,
        registry_source,
    );
    assign_resolved_instance_ids(resolved, root_resolutions, &mut packages).map_err(|detail| {
        LpmError::Internal(format!(
            "failed to assign exact package-instance identities: {detail}"
        ))
    })?;
    Ok(packages)
}

#[allow(clippy::too_many_arguments)]
fn resolved_to_unfinalized_install_packages(
    resolved: &[ResolvedPackage],
    deps: &HashMap<String, String>,
    _root_aliases: &HashMap<String, String>,
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    ambient_peer_installs: &[String],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    registry_source: RegistrySourceContext<'_>,
) -> Vec<InstallPackage> {
    let RegistrySourceContext {
        route_table,
        registry_client,
    } = registry_source;
    let resolved_by_id = resolved
        .iter()
        .map(|package| (package.resolution_id, package))
        .collect::<HashMap<_, _>>();
    let mut root_link_map: HashMap<lpm_common::ResolutionNodeId, Vec<String>> = HashMap::new();
    for local in deps.keys() {
        if let Some(package) = root_resolutions
            .get(local)
            .and_then(|selection| resolved_by_id.get(&selection.target).copied())
        {
            root_link_map
                .entry(package.resolution_id)
                .or_default()
                .push(local.clone());
        }
    }
    // Ambient peer installs also need top-level link
    // entries so `node_modules/<peer>/` resolves at runtime. Unioned
    // here rather than in `deps` so `is_direct` (above) stays false
    // for them — same key shape, separate provenance.
    for ambient in ambient_peer_installs {
        if deps.contains_key(ambient) {
            continue;
        }
        if let Some(package) = root_resolutions
            .get(ambient)
            .and_then(|root| resolved_by_id.get(&root.target).copied())
        {
            // Avoid duplicate locals if the user ALSO listed the peer
            // in their `dependencies` (in which case `deps.keys()`
            // already covered it; we shouldn't double-link).
            let entry = root_link_map.entry(package.resolution_id).or_default();
            if !entry.iter().any(|l| l == ambient) {
                entry.push(ambient.clone());
            }
        }
    }
    // Stable ordering so snapshot tests and binary round-trips don't
    // flap on HashMap iteration order.
    for locals in root_link_map.values_mut() {
        locals.sort();
    }

    resolved
        .iter()
        .map(|r| {
            let name = r.package.canonical_name();
            let version = r.version.to_string();
            let canonical = CanonicalKey::from(&r.package);
            let has_cached_metadata = resolver_cache.contains_key(&canonical);
            let (registry_signatures, registry_published_at, unpacked_size) =
                resolver_cache.get(&canonical).map_or_else(
                    || {
                        (
                            r.registry_signatures.clone(),
                            r.registry_published_at.clone(),
                            None,
                        )
                    },
                    |info| {
                        (
                            info.signatures(&version),
                            info.published_at(&version).map(str::to_owned),
                            info.unpacked_size(&version),
                        )
                    },
                );
            let is_lpm = r.package.is_lpm();
            // Derive the wire-format source string from the active
            // route table, so a `.npmrc`-mapped
            // private mirror gets filed under its real URL.
            let registry_url = registry_source_url_for(&name, route_table, registry_client);
            let source = format!("registry+{registry_url}");
            let root_link_names = root_link_map.get(&r.resolution_id).cloned();
            let is_direct = install_package_is_direct(root_link_names.as_deref(), deps);

            InstallPackage {
                instance_id: None,
                name,
                version,
                source,
                dependencies: r.dependencies.clone(),
                dependency_targets: HashMap::with_capacity(r.dependency_targets.len()),
                aliases: r.aliases.clone(),
                root_link_names,
                is_direct,
                is_lpm,
                optional_dependencies: Some(resolved_optional_dependencies(r)),
                // — peer-context threading. The resolver
                // intersected this package's declared peers against
                // the install set; carry the resulting
                // `(peer_name, version)` list straight through.
                peers: r.peers.to_vec(),
                peer_targets: HashMap::with_capacity(r.peer_targets.len()),
                integrity: r.integrity.clone(),
                unpacked_size,
                registry_signatures,
                registry_published_at,
                registry_publish_time_old_by_modified: matches!(
                    r.publish_time_evidence,
                    lpm_resolver::PublishTimeEvidence::OldEnoughByModified
                ),
                packument_modified: r.packument_modified.clone(),
                platform: r.platform.clone(),
                node_engine: r.node_engine.clone(),
                optional: r.optional,
                tarball_url: r.tarball_url.clone(),
                metadata_checked_for_tarball: has_cached_metadata,
                manifest_fingerprint: None,
            }
        })
        .collect()
}

fn assign_resolved_instance_ids(
    resolved: &[ResolvedPackage],
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    packages: &mut [InstallPackage],
) -> Result<(), String> {
    use sha2::{Digest, Sha256};

    if resolved.len() != packages.len() {
        return Err("resolved and install package cardinalities differ".to_string());
    }
    let by_resolution = resolved
        .iter()
        .enumerate()
        .map(|(index, package)| (package.resolution_id, index))
        .collect::<HashMap<_, _>>();
    if by_resolution.len() != resolved.len() {
        return Err("resolver returned duplicate resolution node IDs".to_string());
    }

    let mut roots = root_resolutions.iter().collect::<Vec<_>>();
    roots.sort_by(|left, right| left.0.cmp(right.0));
    let mut paths = vec![None::<[u8; 32]>; packages.len()];
    let mut queue = VecDeque::with_capacity(packages.len());
    for (local, root) in roots {
        let Some(&index) = by_resolution.get(&root.target) else {
            return Err(format!("root {local:?} references a missing resolver node"));
        };
        let mut hasher = Sha256::new();
        hasher.update(b"lpm-instance-root-v1\0");
        hasher.update(local.as_bytes());
        let digest = hasher.finalize().into();
        if paths[index].is_none() {
            paths[index] = Some(digest);
            queue.push_back(index);
        }
    }

    while let Some(index) = queue.pop_front() {
        let Some(parent_path) = paths[index] else {
            return Err("internal instance traversal queued a node without a path".to_string());
        };
        let mut edges = resolved[index]
            .dependency_targets
            .iter()
            .collect::<Vec<_>>();
        edges.sort_by(|left, right| left.0.cmp(right.0));
        for (local, target) in edges {
            let Some(&target_index) = by_resolution.get(target) else {
                return Err(format!(
                    "package {}@{} dependency {local:?} references a missing resolver node",
                    packages[index].name, packages[index].version,
                ));
            };
            if paths[target_index].is_some() {
                continue;
            }
            let mut hasher = Sha256::new();
            hasher.update(b"lpm-instance-edge-v1\0");
            hasher.update(parent_path);
            hasher.update(local.as_bytes());
            paths[target_index] = Some(hasher.finalize().into());
            queue.push_back(target_index);
        }

        let mut peer_edges = resolved[index].peer_targets.iter().collect::<Vec<_>>();
        peer_edges.sort_by(|left, right| left.0.cmp(right.0));
        for (local, target) in peer_edges {
            let Some(&target_index) = by_resolution.get(target) else {
                return Err(format!(
                    "package {}@{} peer {local:?} references a missing resolver node",
                    packages[index].name, packages[index].version,
                ));
            };
            if paths[target_index].is_some() {
                continue;
            }
            let mut hasher = Sha256::new();
            hasher.update(b"lpm-instance-peer-v1\0");
            hasher.update(parent_path);
            hasher.update(local.as_bytes());
            paths[target_index] = Some(hasher.finalize().into());
            queue.push_back(target_index);
        }
    }

    for (index, path) in paths.into_iter().enumerate() {
        let Some(path) = path else {
            return Err(format!(
                "package {}@{} is unreachable from every exact root",
                packages[index].name, packages[index].version,
            ));
        };
        packages[index].instance_id = Some(lpm_common::PackageInstanceId::derive_from_path_digest(
            &packages[index].name,
            &packages[index].version,
            &packages[index].source,
            path,
        ));
    }

    for (index, resolved_package) in resolved.iter().enumerate() {
        packages[index].dependency_targets.clear();
        packages[index].peer_targets.clear();
        for (local, target) in &resolved_package.dependency_targets {
            let Some(&target_index) = by_resolution.get(target) else {
                return Err(format!(
                    "package {}@{} dependency {local:?} references a missing resolver node",
                    packages[index].name, packages[index].version,
                ));
            };
            let Some(target_instance_id) = packages[target_index].instance_id else {
                return Err(format!(
                    "package {}@{} dependency {local:?} targets an unassigned resolver node",
                    packages[index].name, packages[index].version,
                ));
            };
            packages[index]
                .dependency_targets
                .insert(local.clone(), target_instance_id);
        }
        for (local, target) in resolved_package.peer_targets.iter() {
            let Some(&target_index) = by_resolution.get(target) else {
                return Err(format!(
                    "package {}@{} peer {local:?} references a missing resolver node",
                    packages[index].name, packages[index].version,
                ));
            };
            let Some(target_instance_id) = packages[target_index].instance_id else {
                return Err(format!(
                    "package {}@{} peer {local:?} targets an unassigned resolver node",
                    packages[index].name, packages[index].version,
                ));
            };
            packages[index]
                .peer_targets
                .insert(local.clone(), target_instance_id);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolved_to_unfinalized_install_packages_owned(
    resolved: &mut [ResolvedPackage],
    deps: &HashMap<String, String>,
    _root_aliases: &HashMap<String, String>,
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    ambient_peer_installs: &[String],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    registry_source: RegistrySourceContext<'_>,
) -> Vec<InstallPackage> {
    let RegistrySourceContext {
        route_table,
        registry_client,
    } = registry_source;
    let resolved_ids: HashSet<lpm_common::ResolutionNodeId> = resolved
        .iter()
        .map(|package| package.resolution_id)
        .collect();
    let mut root_link_map: HashMap<lpm_common::ResolutionNodeId, Vec<String>> = HashMap::new();
    for local in deps.keys() {
        if let Some(target) = root_resolutions
            .get(local)
            .map(|selection| selection.target)
            .filter(|id| resolved_ids.contains(id))
        {
            root_link_map.entry(target).or_default().push(local.clone());
        }
    }
    for ambient in ambient_peer_installs {
        if deps.contains_key(ambient) {
            continue;
        }
        if let Some(target) = root_resolutions
            .get(ambient)
            .map(|root| root.target)
            .filter(|id| resolved_ids.contains(id))
        {
            let entry = root_link_map.entry(target).or_default();
            if !entry.iter().any(|l| l == ambient) {
                entry.push(ambient.clone());
            }
        }
    }
    for locals in root_link_map.values_mut() {
        locals.sort();
    }

    resolved
        .iter_mut()
        .map(|r| {
            let is_optional = r.optional;
            let peers = r.peers.to_vec();
            let peer_targets_cap = r.peer_targets.len();
            let (
                resolution_id,
                name,
                version,
                is_lpm,
                has_cached_metadata,
                registry_signatures,
                registry_published_at,
                unpacked_size,
                dependencies,
                dependency_targets_cap,
                aliases,
                optional_dependencies,
                integrity,
                registry_publish_time_old_by_modified,
                packument_modified,
                platform,
                node_engine,
                tarball_url,
            ) = if let Some(core) = Arc::get_mut(&mut r.shared) {
                let name = core.package.canonical_name();
                let version = core.version.to_string();
                let canonical = CanonicalKey::from(&core.package);
                let has_cached_metadata = resolver_cache.contains_key(&canonical);
                let (registry_signatures, registry_published_at, unpacked_size) =
                    resolver_cache.get(&canonical).map_or_else(
                        || {
                            (
                                std::mem::take(&mut core.registry_signatures),
                                core.registry_published_at.take(),
                                None,
                            )
                        },
                        |info| {
                            (
                                info.signatures(&version),
                                info.published_at(&version).map(str::to_owned),
                                info.unpacked_size(&version),
                            )
                        },
                    );
                let optional_dependencies = resolved_optional_dependencies_owned(
                    &mut core.optional_dependencies,
                    &core.dependency_targets,
                );
                let registry_publish_time_old_by_modified = matches!(
                    core.publish_time_evidence,
                    lpm_resolver::PublishTimeEvidence::OldEnoughByModified
                );
                (
                    core.resolution_id,
                    name,
                    version,
                    core.package.is_lpm(),
                    has_cached_metadata,
                    registry_signatures,
                    registry_published_at,
                    unpacked_size,
                    std::mem::take(&mut core.dependencies),
                    core.dependency_targets.len(),
                    std::mem::take(&mut core.aliases),
                    optional_dependencies,
                    core.integrity.take(),
                    registry_publish_time_old_by_modified,
                    core.packument_modified.take(),
                    core.platform.take(),
                    core.node_engine.take(),
                    core.tarball_url.take(),
                )
            } else {
                let name = r.package.canonical_name();
                let version = r.version.to_string();
                let canonical = CanonicalKey::from(&r.package);
                let has_cached_metadata = resolver_cache.contains_key(&canonical);
                let (registry_signatures, registry_published_at, unpacked_size) =
                    resolver_cache.get(&canonical).map_or_else(
                        || {
                            (
                                r.registry_signatures.clone(),
                                r.registry_published_at.clone(),
                                None,
                            )
                        },
                        |info| {
                            (
                                info.signatures(&version),
                                info.published_at(&version).map(str::to_owned),
                                info.unpacked_size(&version),
                            )
                        },
                    );
                let optional_dependencies = resolved_optional_dependencies(r);
                let registry_publish_time_old_by_modified = matches!(
                    r.publish_time_evidence,
                    lpm_resolver::PublishTimeEvidence::OldEnoughByModified
                );
                (
                    r.resolution_id,
                    name,
                    version,
                    r.package.is_lpm(),
                    has_cached_metadata,
                    registry_signatures,
                    registry_published_at,
                    unpacked_size,
                    r.dependencies.clone(),
                    r.dependency_targets.len(),
                    r.aliases.clone(),
                    optional_dependencies,
                    r.integrity.clone(),
                    registry_publish_time_old_by_modified,
                    r.packument_modified.clone(),
                    r.platform.clone(),
                    r.node_engine.clone(),
                    r.tarball_url.clone(),
                )
            };
            let registry_url = registry_source_url_for(&name, route_table, registry_client);
            let source = format!("registry+{registry_url}");
            let root_link_names = root_link_map.remove(&resolution_id);
            let is_direct = install_package_is_direct(root_link_names.as_deref(), deps);

            InstallPackage {
                instance_id: None,
                name,
                version,
                source,
                dependencies,
                dependency_targets: HashMap::with_capacity(dependency_targets_cap),
                aliases,
                root_link_names,
                is_direct,
                is_lpm,
                optional_dependencies: Some(optional_dependencies),
                peers,
                peer_targets: HashMap::with_capacity(peer_targets_cap),
                integrity,
                unpacked_size,
                registry_signatures,
                registry_published_at,
                registry_publish_time_old_by_modified,
                packument_modified,
                platform,
                node_engine,
                optional: is_optional,
                tarball_url,
                metadata_checked_for_tarball: has_cached_metadata,
                manifest_fingerprint: None,
            }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn resolved_to_install_packages_with_workspace_members(
    resolved: &[ResolvedPackage],
    deps: &HashMap<String, String>,
    root_aliases: &HashMap<String, String>,
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    ambient_peer_installs: &[String],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    registry_source: RegistrySourceContext<'_>,
    workspace_members: &[WorkspaceMemberLink],
    local_override_targets: &[LocalOverrideTarget],
    local_override_nodes: &HashSet<lpm_common::ResolutionNodeId>,
    project_dir: &Path,
) -> Result<Vec<InstallPackage>, LpmError> {
    let mut packages = resolved_to_unfinalized_install_packages(
        resolved,
        deps,
        root_aliases,
        root_resolutions,
        ambient_peer_installs,
        resolver_cache,
        registry_source,
    );
    rewrite_workspace_resolved_sources(
        resolved,
        &mut packages,
        resolver_cache,
        workspace_members,
        local_override_targets,
        local_override_nodes,
        project_dir,
    )?;
    assign_resolved_instance_ids(resolved, root_resolutions, &mut packages).map_err(|detail| {
        LpmError::Internal(format!(
            "failed to assign exact package-instance identities after workspace source resolution: {detail}"
        ))
    })?;
    Ok(packages)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolved_to_install_packages_with_workspace_members_owned(
    mut resolved: Vec<ResolvedPackage>,
    deps: &HashMap<String, String>,
    root_aliases: &HashMap<String, String>,
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    ambient_peer_installs: &[String],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    registry_source: RegistrySourceContext<'_>,
    workspace_members: &[WorkspaceMemberLink],
    local_override_targets: &[LocalOverrideTarget],
    local_override_nodes: &HashSet<lpm_common::ResolutionNodeId>,
    project_dir: &Path,
) -> Result<Vec<InstallPackage>, LpmError> {
    let mut packages = resolved_to_unfinalized_install_packages_owned(
        &mut resolved,
        deps,
        root_aliases,
        root_resolutions,
        ambient_peer_installs,
        resolver_cache,
        registry_source,
    );
    rewrite_workspace_resolved_sources(
        &resolved,
        &mut packages,
        resolver_cache,
        workspace_members,
        local_override_targets,
        local_override_nodes,
        project_dir,
    )?;
    assign_resolved_instance_ids(&resolved, root_resolutions, &mut packages).map_err(|detail| {
        LpmError::Internal(format!(
            "failed to assign exact package-instance identities after workspace source resolution: {detail}"
        ))
    })?;
    Ok(packages)
}

#[cfg(test)]
mod rewrite_notice_tests {
    use super::*;

    #[test]
    fn fast_path_lockfile_notice_is_absent_for_importer_only_rewrite() {
        let notices = fast_path_lockfile_rewrite_notices(TarballUrlChanges::default(), 0, 0);

        assert!(
            notices.is_empty(),
            "repairing TOML-only importer metadata must stay silent: {notices:?}",
        );
    }

    #[test]
    fn a_rewrite_says_how_many_packages_got_their_sha512() {
        let notices = fast_path_lockfile_rewrite_notices(TarballUrlChanges::default(), 2, 0);

        assert_eq!(
            notices,
            ["Recorded the sha512 integrity of 2 package(s) in lockfile"]
        );
    }

    #[test]
    fn a_rewrite_says_how_many_missing_integrities_it_repaired() {
        let notices = fast_path_lockfile_rewrite_notices(TarballUrlChanges::default(), 0, 3);

        assert_eq!(
            notices,
            ["Repaired missing integrity hash for 3 package(s) in lpm.lock"]
        );
    }

    #[test]
    fn a_rewrite_says_how_many_tarball_urls_it_refreshed_and_removed() {
        let notices = fast_path_lockfile_rewrite_notices(
            TarballUrlChanges {
                refreshed: 1,
                removed: 3,
            },
            0,
            0,
        );

        assert_eq!(
            notices,
            [
                "Refreshed 1 stale tarball URL(s) in lockfile",
                "Removed 3 tarball URL(s) from lockfile: a URL with a query or a fragment isn't kept",
            ]
        );
    }

    fn registry_row(name: &str, tarball: Option<&str>) -> lpm_lockfile::LockedPackage {
        lpm_lockfile::LockedPackage {
            name: name.into(),
            version: "1.0.0".into(),
            source: Some(DEFAULT_REGISTRY_SOURCE.into()),
            tarball: tarball.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn a_rewrite_drops_every_locked_url_with_a_query_and_counts_what_it_changed() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.packages = vec![
            registry_row(
                "kept",
                Some("https://registry.example.test/kept/-/kept-1.0.0.tgz"),
            ),
            registry_row(
                "signed",
                Some("https://cdn.example.test/blobs/signed?sig=value"),
            ),
            registry_row(
                "moved",
                Some("https://registry.example.test/moved/-/old.tgz"),
            ),
            registry_row(
                "now-signed",
                Some("https://registry.example.test/now/-/now.tgz"),
            ),
        ];
        let key = |row: &lpm_lockfile::LockedPackage| locked_package_key(row);
        let fresh = HashMap::from([
            (
                key(&lockfile.packages[2]),
                Some("https://registry.example.test/moved/-/new.tgz".to_string()),
            ),
            (key(&lockfile.packages[3]), None),
        ]);

        let changes = patch_fresh_tarball_urls(&mut lockfile, &fresh);

        assert_eq!(
            changes,
            TarballUrlChanges {
                refreshed: 1,
                removed: 2
            }
        );
        let tarballs: Vec<_> = lockfile
            .packages
            .iter()
            .map(|row| row.tarball.as_deref())
            .collect();
        assert_eq!(
            tarballs,
            [
                Some("https://registry.example.test/kept/-/kept-1.0.0.tgz"),
                None,
                Some("https://registry.example.test/moved/-/new.tgz"),
                None,
            ]
        );
    }

    #[test]
    fn filter_platform_packages_detaches_ambient_peer_only_needed_by_skipped_optional() {
        let foreign_os = if cfg!(target_os = "macos") {
            "linux"
        } else {
            "darwin"
        };
        let mk_pkg = |name: &str| InstallPackage {
            instance_id: None,
            name: name.into(),
            version: "1.0.0".into(),
            source: DEFAULT_REGISTRY_SOURCE.into(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: false,
            is_lpm: false,
            optional_dependencies: None,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        };
        let mut root_app = mk_pkg("root-app");
        root_app.is_direct = true;
        root_app.root_link_names = Some(vec!["root-app".into()]);
        root_app
            .dependencies
            .push(("foreign-opt".into(), "1.0.0".into()));

        let mut foreign_opt = mk_pkg("foreign-opt");
        foreign_opt.optional = true;
        foreign_opt.platform = Some(lpm_resolver::PlatformMeta {
            os: vec![foreign_os.into()],
            cpu: Vec::new(),
            libc: Vec::new(),
        });
        foreign_opt
            .dependencies
            .push(("orphan-peer".into(), "1.0.0".into()));

        let mut orphan_peer = mk_pkg("orphan-peer");
        orphan_peer.is_direct = false;
        orphan_peer.root_link_names = Some(vec!["orphan-peer".into()]);

        let mut packages = vec![root_app, foreign_opt, orphan_peer];

        let skipped =
            filter_platform_packages_for_install(&mut packages, &["orphan-peer".to_string()])
                .expect("platform filter succeeds");
        assert_eq!(skipped, 1);
        let kept_names: Vec<&str> = packages.iter().map(|pkg| pkg.name.as_str()).collect();
        assert_eq!(kept_names, vec!["root-app"]);
    }

    #[test]
    fn resolve_effective_package_extensions_reads_top_level_lowest_precedence() {
        let root_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(r#"{"name": "root"}"#).unwrap();
        let pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "packageExtensions": {
                    "foo@*": { "dependencies": { "a": "^1.0.0", "b": "^1.0.0" } }
                },
                "lpm": {
                    "packageExtensions": {
                        "foo@*": { "dependencies": { "a": "^2.0.0" } }
                    }
                }
            }"#,
        )
        .unwrap();
        assert!(!package_inherits_root_overrides_and_extensions_only(
            &pkg, &root_pkg
        ));
        let catalogs = HashMap::new();
        let (effective, _) =
            resolve_effective_package_extensions(&pkg, None, false, &catalogs).unwrap();
        let rule = effective.entries.get("foo@*").expect("merged foo@* rule");
        assert_eq!(
            rule.dependencies.get("a").map(String::as_str),
            Some("^2.0.0"),
            "lpm.packageExtensions must override top-level packageExtensions"
        );
        assert_eq!(
            rule.dependencies.get("b").map(String::as_str),
            Some("^1.0.0"),
            "top-level packageExtensions entries must be preserved when not overridden"
        );

        // Two separately parsed workspace-root manifests must not re-merge root top-level
        // packageExtensions on top of pnpm.packageExtensions / lpm.packageExtensions.
        let root_a: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "packageExtensions": {
                    "foo@*": { "dependencies": { "a": "^1.0.0", "b": "^1.0.0" } }
                },
                "pnpm": {
                    "packageExtensions": {
                        "foo@*": { "dependencies": { "a": "^2.0.0" } }
                    }
                }
            }"#,
        )
        .unwrap();
        let root_b = root_a.clone();
        let (root_effective, _) =
            resolve_effective_package_extensions(&root_a, Some(&root_b), true, &catalogs).unwrap();
        let root_rule = root_effective
            .entries
            .get("foo@*")
            .expect("merged root foo@* rule");
        assert_eq!(
            root_rule.dependencies.get("a").map(String::as_str),
            Some("^2.0.0"),
            "workspace root pnpm.packageExtensions must not be overwritten by cloned root top-level packageExtensions"
        );
        assert_eq!(
            root_rule.dependencies.get("b").map(String::as_str),
            Some("^1.0.0"),
        );
    }

    #[test]
    fn loopback_registry_replay_does_not_claim_an_insecure_install() {
        for loopback in [
            "registry+http://127.0.0.1:4873",
            "registry+http://localhost:4873",
            "registry+http://[::1]:4873",
            "http://127.0.0.1:8080/pkg.tgz",
            "registry+https://registry.npmjs.org",
        ] {
            assert!(
                !source_is_non_loopback_http(loopback),
                "{loopback} must not be counted as an insecure remote HTTP source"
            );
        }
        for remote in [
            "registry+http://registry.internal.example:4873",
            "registry+http://10.0.0.5:4873",
            "http://downloads.example.com/pkg.tgz",
        ] {
            assert!(
                source_is_non_loopback_http(remote),
                "{remote} must be counted as an unencrypted remote HTTP source"
            );
        }
    }

    #[tokio::test]
    async fn hydrate_missing_publish_times_propagates_lpm_fetch_errors() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.down"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(None);
        let mut pkgs = vec![InstallPackage {
            instance_id: None,
            name: "@lpm.dev/acme.down".into(),
            version: "1.0.0".into(),
            source: format!("registry+{}", server.uri()),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: false,
            is_lpm: true,
            optional_dependencies: None,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        }];
        let err = hydrate_missing_publish_times_in_memory(
            &mut pkgs,
            &client,
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
        )
        .await
        .expect_err(
            "503 from LPM metadata endpoint must surface as an error, not missing publish time",
        );
        assert!(
            !err.to_string().contains("no publish timestamp"),
            "transport error must not be disguised as missing timestamp: {err}"
        );
    }

    #[tokio::test]
    async fn hydrate_missing_publish_times_does_not_assign_trusted_timestamp_to_foreign_origin() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/shared-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "shared-pkg",
                "time": { "1.0.0": "2020-01-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.widget"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "@lpm.dev/acme.widget",
                "versions": { "1.0.0": { "name": "@lpm.dev/acme.widget", "version": "1.0.0" } },
                "time": { "1.0.0": "2020-01-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);
        let mk_pkg = |name: &str, source: String, is_lpm: bool| InstallPackage {
            instance_id: None,
            name: name.into(),
            version: "1.0.0".into(),
            source,
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: false,
            is_lpm,
            optional_dependencies: None,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        };
        let mut pkgs = vec![
            mk_pkg("shared-pkg", format!("registry+{}", server.uri()), false),
            mk_pkg(
                "shared-pkg",
                "registry+https://foreign.example.com".into(),
                false,
            ),
            mk_pkg(
                "@lpm.dev/acme.widget",
                format!("registry+{}", server.uri()),
                true,
            ),
            mk_pkg(
                "@lpm.dev/acme.widget",
                "registry+https://foreign.example.com".into(),
                true,
            ),
        ];

        hydrate_missing_publish_times_in_memory(
            &mut pkgs,
            &client,
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
        )
        .await
        .unwrap();

        assert_eq!(
            pkgs[0].registry_published_at.as_deref(),
            Some("2020-01-01T00:00:00.000Z")
        );
        assert_eq!(
            pkgs[1].registry_published_at, None,
            "trusted npm publish time must NEVER overwrite a foreign-origin instance"
        );
        assert_eq!(
            pkgs[2].registry_published_at.as_deref(),
            Some("2020-01-01T00:00:00.000Z")
        );
        assert_eq!(
            pkgs[3].registry_published_at, None,
            "trusted @lpm.dev publish time must NEVER overwrite a foreign-origin instance"
        );
    }

    #[test]
    fn workspace_packages_prior_publish_times_preserved_when_packages_vec_empty() {
        let mut ws_lf = lpm_lockfile::Lockfile::default();
        ws_lf.workspace_packages.insert(
            "rx-dom@19.1.0".into(),
            lpm_lockfile::LockedPackage {
                name: "rx-dom".into(),
                version: "19.1.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                integrity: Some("sha512-rxdom".into()),
                registry_published_at: Some("2020-01-01T00:00:00.000Z".into()),
                ..Default::default()
            },
        );
        let indexed = index_prior_published_at_from_lockfile(&ws_lf);
        let mut current = lpm_lockfile::LockedPackage {
            name: "rx-dom".into(),
            version: "19.1.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-rxdom".into()),
            registry_published_at: None,
            ..Default::default()
        };
        normalize_locked_publish_time(&mut current, false, &indexed);
        assert_eq!(
            current.registry_published_at.as_deref(),
            Some("2020-01-01T00:00:00.000Z")
        );
    }

    #[tokio::test]
    async fn hydrate_missing_publish_times_isolates_same_host_different_path_feeds() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/npm/feed-a/shared-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "shared-pkg",
                "time": { "1.0.0": "2020-01-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;

        let feed_a_url = format!("{}/api/npm/feed-a", server.uri());
        let feed_b_url = format!("{}/api/npm/feed-b", server.uri());
        let npmrc_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            npmrc_dir.path().join(".npmrc"),
            format!("registry={feed_a_url}\n"),
        )
        .unwrap();
        let route_table = lpm_registry::RouteTable::from_env_and_filesystem(npmrc_dir.path())
            .expect("route table");
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);

        let mk_pkg = |source: String| InstallPackage {
            instance_id: None,
            name: "shared-pkg".into(),
            version: "1.0.0".into(),
            source,
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: false,
            is_lpm: false,
            optional_dependencies: None,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        };
        let mut pkgs = vec![
            mk_pkg(format!("registry+{feed_a_url}")),
            mk_pkg(format!("registry+{feed_b_url}")),
        ];

        hydrate_missing_publish_times_in_memory(&mut pkgs, &client, &route_table)
            .await
            .unwrap();

        assert_eq!(
            pkgs[0].registry_published_at.as_deref(),
            Some("2020-01-01T00:00:00.000Z"),
            "matching path-prefixed custom feed must hydrate"
        );
        assert_eq!(
            pkgs[1].registry_published_at, None,
            "different path-prefixed feed on the same host must NOT receive feed-a's publish time"
        );
    }

    #[tokio::test]
    async fn member_install_inherits_prior_publish_time_from_coordinator_workspace_packages() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::create_dir_all(root.join("packages/b")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"@ws/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/b/package.json"),
            r#"{"name":"@ws/b","version":"1.0.0"}"#,
        )
        .unwrap();

        let valid_integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let rx_id = lpm_common::PackageInstanceId::derive("rx-dom", "19.1.0", "", "rx-dom");
        let mut a_lf = lpm_lockfile::Lockfile::new();
        a_lf.set_packages(vec![lpm_lockfile::LockedPackage {
            instance_id: Some(rx_id),
            name: "rx-dom".into(),
            version: "19.1.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some(valid_integrity.into()),
            tarball: Some("https://registry.npmjs.org/rx-dom/-/rx-dom-19.1.0.tgz".into()),
            registry_published_at: Some("2020-01-01T00:00:00.000Z".into()),
            ..Default::default()
        }]);
        a_lf.root_resolutions.insert(
            "rx-dom".into(),
            lpm_lockfile::LockedRootResolution {
                package: "rx-dom".into(),
                version: "19.1.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                instance_id: Some(rx_id),
            },
        );
        a_lf.importers.insert(
            ".".into(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "rx-dom".into(),
                    "^19.0.0".into(),
                )]),
                ..Default::default()
            },
        );
        let b_lf = lpm_lockfile::Lockfile::new();
        let mut ws_lf = lpm_lockfile::Lockfile::new();
        ws_lf.absorb_importer("packages/a", a_lf).unwrap();
        ws_lf.absorb_importer("packages/b", b_lf).unwrap();
        assert!(
            !ws_lf.workspace_packages.is_empty(),
            "workspace union must store rx-dom in workspace_packages"
        );
        std::fs::write(root.join("lpm.lock"), ws_lf.to_toml().unwrap()).unwrap();

        let member_b = root.join("packages/b");
        let nonexistent_member_lock = member_b.join("lpm.lock");
        assert!(
            !nonexistent_member_lock.exists(),
            "member lockfile must not exist on disk in workspace mode"
        );

        let pkg = InstallPackage {
            instance_id: None,
            name: "rx-dom".into(),
            version: "19.1.0".into(),
            source: "registry+https://registry.npmjs.org".into(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: true,
            is_lpm: false,
            optional_dependencies: None,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: Some(valid_integrity.into()),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        };
        let deps = HashMap::new();
        let removed_peers = std::collections::BTreeMap::new();
        let linked_members = HashMap::new();
        let patches = lpm_lockfile::LockfilePatches::default();
        let snapshot = lpm_lockfile::ImporterSnapshot::default();
        let provenance = std::collections::BTreeMap::new();
        let fresh_urls = HashMap::new();
        let proven_pins = HashMap::new();
        let repaired_integrities = HashMap::new();

        let generated = workspace_lockfile::scope_member_install(&member_b, async {
            let first_cache = workspace_lockfile::active_existing_publish_times()
                .expect("active workspace coordinator publish times");
            let second_cache = workspace_lockfile::active_existing_publish_times()
                .expect("active workspace coordinator publish times");
            assert!(
                Arc::ptr_eq(&first_cache, &second_cache),
                "coordinator publish-time index must be built once and reused via Arc"
            );
            let input = OnlineLockfileWritePhaseInput {
                project_dir: &member_b,
                lockfile_path: &nonexistent_member_lock,
                used_lockfile: false,
                resolved_with: "lpm-test",
                auto_isolated_peer_conflicts: false,
                packages_for_lockfile: std::slice::from_ref(&pkg),
                deps: &deps,
                ambient_peer_installs_for_lockfile: &[],
                removed_peers_for_lockfile: &removed_peers,
                catalog_resolutions: &[],
                dependency_catalog_resolution_count: 0,
                linked_member_versions: &linked_members,
                override_catalog_resolutions: &[],
                applied_overrides: &[],
                current_lockfile_patches: &patches,
                current_importer_snapshot: &snapshot,
                verified_provenance: &provenance,
                frozen_lockfile_active: false,
                fast_path_lockfile: None,
                fresh_urls: &fresh_urls,
                proven_pins: &proven_pins,
                repaired_integrities: &repaired_integrities,
                unrecordable_tarball_hints: 0,
                obsolete_binary_lockfile: false,
                skip_write_when_unchanged: false,
                json_output: false,
            };
            fresh_resolved_lockfile_with_policy(&input, false)
        })
        .await
        .unwrap();

        assert_eq!(
            generated.packages[0].registry_published_at.as_deref(),
            Some("2020-01-01T00:00:00.000Z"),
            "member install must inherit registry_published_at from active coordinator workspace_packages without reading nonexistent <member>/lpm.lock"
        );
    }

    #[test]
    fn sync_locked_runtimes_respects_allow_flag_and_writes_owning_lockfile_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22.14.0\n").unwrap();
        let member = dir.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();

        let lockfile = lpm_lockfile::Lockfile::new();
        let root_lock_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&root_lock_path).unwrap();
        let before = std::fs::read_to_string(&root_lock_path).unwrap();

        // Disabled sync (frozen / CI / lpm run) must never touch the lockfile.
        assert!(!sync_locked_runtimes_in_existing_lockfile(&member, false).unwrap());
        assert_eq!(std::fs::read_to_string(&root_lock_path).unwrap(), before);
        assert!(
            !member.join(lpm_lockfile::LOCKFILE_NAME).exists(),
            "member directory must never receive a lockfile copy"
        );
    }

    #[test]
    fn refresh_install_hash_after_runtime_sync_preserves_security_key_and_drops_stale_proof() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = r#"{"name":"app","version":"1.0.0"}"#;
        std::fs::write(dir.path().join("package.json"), pkg).unwrap();
        std::fs::create_dir_all(dir.path().join(".lpm")).unwrap();

        let pre_lock = "lockfile_version = 14\n";
        let post_lock = "lockfile_version = 14\n\n[runtimes.node]\nversion = \"22.14.0\"\n";
        let lock_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        std::fs::write(&lock_path, post_lock).unwrap();

        let platform = lpm_store::v2::PlatformTuple::current();
        let pre_hash = crate::install_state::compute_install_hash_v10(
            pkg,
            pre_lock,
            &[],
            lpm_linker::LinkerMode::Linked,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        let plat_key = format!(
            "{}/{}/{}",
            platform.os,
            platform.cpu,
            platform.libc.as_deref().unwrap_or("none")
        );
        let original = format!(
            "{pre_hash}\nm:1:2\nl:linked\ni:source\np:{plat_key}\na:disabled\ne:none\nn:none\nq:sigstore=enforced\nf:stale-sync-noop-proof\n"
        );
        let hash_path = dir.path().join(".lpm/install-hash");
        std::fs::write(&hash_path, &original).unwrap();

        let refreshed = crate::install_state::refresh_install_hash_after_lockfile_runtimes_sync(
            dir.path(),
            &lock_path,
            pre_lock,
            post_lock,
        )
        .unwrap();
        assert!(refreshed, "matching pre-sync install-hash should refresh");

        let after = std::fs::read_to_string(&hash_path).unwrap();
        assert!(
            after.lines().any(|l| l == "q:sigstore=enforced"),
            "security verification metadata line (`q:`) must be preserved, got:\n{after}"
        );
        assert!(
            !after.lines().any(|l| l.starts_with("f:")),
            "stale sync-noop lockfile proof line (`f:`) must be dropped, got:\n{after}"
        );
    }

    #[test]
    fn runtime_checksum_conflict_classifier_flags_locked_conflicts() {
        let err = LpmError::Runtime(
            "installed node@22.14.0 checksum for node-v22.14.0-darwin-arm64.tar.gz (sha256-aaa) conflicts with lpm.lock (sha256-bbb)"
                .to_string(),
        );
        assert!(is_runtime_checksum_conflict_error(&err));
        assert!(!is_runtime_checksum_conflict_error(&LpmError::Lockfile(
            "transient write error".to_string()
        )));
    }

    #[test]
    fn runtime_lock_sync_stamp_invalidates_when_locked_lower_matching_version_arrives() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);

        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(project.path().join(".nvmrc"), "22\n").unwrap();

        // Lockfile pins 22.14.0 without checksums yet; 22.15.0 is already installed.
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.runtimes.insert(
            "node".to_string(),
            lpm_lockfile::LockfileRuntime {
                version: "22.14.0".to_string(),
                checksums: std::collections::BTreeMap::new(),
            },
        );
        let lock_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();

        let seed_node = |version: &str, with_sidecar: Option<&str>| {
            let dir = home.path().join("runtimes/node").join(version);
            #[cfg(unix)]
            let bin = {
                let bin_dir = dir.join("bin");
                std::fs::create_dir_all(&bin_dir).unwrap();
                bin_dir.join("node")
            };
            #[cfg(windows)]
            let bin = {
                std::fs::create_dir_all(&dir).unwrap();
                dir.join("node.exe")
            };
            std::fs::write(&bin, "#!/bin/sh\necho ok\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            if let Some(sha) = with_sidecar {
                let archive = format!("node-v{version}-darwin-arm64.tar.gz");
                let meta = lpm_runtime::download::InstalledRuntimeChecksums {
                    filename: archive.clone(),
                    sha256: sha.to_string(),
                    platform_checksums: std::collections::BTreeMap::from([(
                        archive,
                        format!("sha256-{sha}"),
                    )]),
                };
                std::fs::write(
                    dir.join(".lpm-archive.json"),
                    serde_json::to_vec(&meta).unwrap(),
                )
                .unwrap();
            }
        };

        seed_node("22.15.0", Some(&"b".repeat(64)));

        // First sync: 22.14.0 is not installed yet so lockfile is unchanged and
        // the sync stamp is written.
        assert!(!sync_locked_runtimes_in_existing_lockfile(project.path(), true).unwrap());
        assert!(
            project
                .path()
                .join(".lpm")
                .join(RUNTIME_LOCK_SYNC_STAMP_FILE)
                .is_file(),
            "first no-op sync should write runtime-lock-sync stamp"
        );

        // Now 22.14.0 arrives with its verified checksum sidecar while 22.15.0
        // remains the highest installed 22.x release.
        let sha_22_14 = "a".repeat(64);
        seed_node("22.14.0", Some(&sha_22_14));

        assert!(
            sync_locked_runtimes_in_existing_lockfile(project.path(), true).unwrap(),
            "arrival of locked 22.14.0 must invalidate stamp and update lpm.lock checksums"
        );
        let updated = lpm_lockfile::Lockfile::read_full_for_project(project.path()).unwrap();
        let node_pin = updated.runtimes.get("node").expect("node runtime entry");
        assert_eq!(node_pin.version, "22.14.0");
        assert_eq!(
            node_pin
                .checksums
                .get("node-v22.14.0-darwin-arm64.tar.gz")
                .map(String::as_str),
            Some(format!("sha256-{sha_22_14}").as_str())
        );
    }

    #[test]
    fn resolved_to_install_packages_owned_matches_borrowed_projection() {
        let project = tempfile::tempdir().unwrap();
        let node_id = lpm_common::ResolutionNodeId::new(1);
        let child_id = lpm_common::ResolutionNodeId::new(2);
        let parent = lpm_resolver::ResolvedPackage::from_parts(
            node_id,
            lpm_resolver::ResolverPackage::npm("parent-pkg"),
            lpm_resolver::NpmVersion::parse("1.2.3").unwrap(),
            vec![("child-alias".to_string(), "2.0.0".to_string())],
            HashMap::from([("child-alias".to_string(), child_id)]),
            HashSet::from(["child-alias".to_string()]),
            HashMap::from([("child-alias".to_string(), "child-pkg".to_string())]),
            Vec::new(),
            HashMap::new(),
            Some("https://registry.npmjs.org/parent-pkg/-/parent-pkg-1.2.3.tgz".to_string()),
            Some("sha512-parent123".to_string()),
            None,
            Some(">=18".to_string()),
            false,
        );
        let child = lpm_resolver::ResolvedPackage::from_parts(
            child_id,
            lpm_resolver::ResolverPackage::npm("child-pkg"),
            lpm_resolver::NpmVersion::parse("2.0.0").unwrap(),
            Vec::new(),
            HashMap::new(),
            HashSet::new(),
            HashMap::new(),
            Vec::new(),
            HashMap::new(),
            Some("https://registry.npmjs.org/child-pkg/-/child-pkg-2.0.0.tgz".to_string()),
            Some("sha512-child200".to_string()),
            None,
            None,
            true,
        );
        let resolved = vec![parent, child];
        let deps = HashMap::from([("parent-pkg".to_string(), "^1.0.0".to_string())]);
        let root_aliases = HashMap::new();
        let root_resolutions = HashMap::from([(
            "parent-pkg".to_string(),
            lpm_resolver::RootResolution {
                target: node_id,
                package: "parent-pkg".to_string(),
                version: "1.2.3".to_string(),
            },
        )]);
        let resolver_cache = HashMap::new();
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let client = RegistryClient::new().with_cache_dir(None);
        let source_ctx = RegistrySourceContext::new(&route_table, &client);

        let borrowed = resolved_to_install_packages_with_workspace_members(
            &resolved,
            &deps,
            &root_aliases,
            &root_resolutions,
            &[],
            &resolver_cache,
            source_ctx,
            &[],
            &[],
            &HashSet::new(),
            project.path(),
        )
        .unwrap();
        let owned = resolved_to_install_packages_with_workspace_members_owned(
            resolved,
            &deps,
            &root_aliases,
            &root_resolutions,
            &[],
            &resolver_cache,
            source_ctx,
            &[],
            &[],
            &HashSet::new(),
            project.path(),
        )
        .unwrap();

        assert_eq!(owned.len(), borrowed.len());
        for (o, b) in owned.iter().zip(borrowed.iter()) {
            assert_eq!(o.name, b.name);
            assert_eq!(o.version, b.version);
            assert_eq!(o.instance_id, b.instance_id);
            assert_eq!(o.dependencies, b.dependencies);
            assert_eq!(o.dependency_targets, b.dependency_targets);
            assert_eq!(o.optional_dependencies, b.optional_dependencies);
            assert_eq!(o.aliases, b.aliases);
            assert_eq!(o.integrity, b.integrity);
            assert_eq!(o.tarball_url, b.tarball_url);
            assert_eq!(o.node_engine, b.node_engine);
            assert_eq!(o.optional, b.optional);
        }
    }
}
