use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::PackageInstanceId;
use sha2::{Digest, Sha256};

use crate::{
    ImporterSnapshot, LockedPackage, LockedRegistrySignature, LockedRootResolution, Lockfile,
    LockfileError, LockfilePatches, Source, ValidatedLockfile,
};

/// Controls whether reading a workspace lockfile covers only the selected
/// importer or expands to all workspace importers when invoked at the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImporterScope {
    /// Always keep only the selected project or member importer.
    Selected,
    /// Expand to all workspace importers when the selected importer is `"."`
    /// and the lockfile carries workspace projections (including union
    /// lockfiles that omit a `"."` importer). Inside a member, keep only that
    /// member's view.
    SelectedOrAllAtRoot,
}

/// Dependency scope of a direct root edge in a merged workspace lockfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergedRootScope {
    Dev,
    Optional,
    Required,
}

/// One direct dependency root from a specific workspace importer into
/// [`MergedImporterLockfile::lockfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedRoot {
    pub importer: String,
    pub local_name: String,
    pub package_index: usize,
    pub scope: MergedRootScope,
}

/// Per-importer projection metadata preserved during [`ImporterSet::merge`].
#[derive(Debug, Clone)]
pub struct MergedMemberProjection {
    pub importer: String,
    pub lockfile: Arc<Lockfile>,
    pub instance_id_remap: HashMap<PackageInstanceId, PackageInstanceId>,
    pub package_index_map: Vec<usize>,
}

impl MergedMemberProjection {
    /// Translate a member-local instance ID into its corresponding ID in
    /// [`MergedImporterLockfile::lockfile`].
    pub fn remapped_instance_id(&self, id: PackageInstanceId) -> PackageInstanceId {
        self.instance_id_remap.get(&id).copied().unwrap_or(id)
    }

    pub fn remapped_optional_instance_id(
        &self,
        id: Option<PackageInstanceId>,
    ) -> Option<PackageInstanceId> {
        id.map(|id| self.remapped_instance_id(id))
    }
}

/// Merged workspace-wide lockfile view across all importers in an [`ImporterSet`].
#[derive(Debug, Clone)]
pub struct MergedImporterLockfile {
    pub lockfile: Arc<Lockfile>,
    pub roots: Vec<MergedRoot>,
    pub members: Vec<MergedMemberProjection>,
}

impl MergedImporterLockfile {
    /// Translate a member-local instance ID for `importer` into its
    /// corresponding ID in `self.lockfile`.
    pub fn remapped_instance_id(&self, importer: &str, id: PackageInstanceId) -> PackageInstanceId {
        self.members
            .iter()
            .find(|member| member.importer == importer)
            .map_or(id, |member| member.remapped_instance_id(id))
    }
}

/// Resolved set of lockfile importers scoped to either a single project/member
/// or an entire workspace at its root.
#[derive(Debug, Clone)]
pub struct ImporterSet {
    path: PathBuf,
    root_dir: PathBuf,
    selected_importer: String,
    lockfile: ValidatedLockfile,
    importers: Vec<String>,
    covers_workspace: bool,
}

impl ImporterSet {
    pub fn read(project_dir: &Path, scope: ImporterScope) -> Result<Self, LockfileError> {
        let selected =
            crate::io::read_project_document_shared(crate::io::project_view_root(project_dir))?;
        Ok(Self::from_validated(
            selected.path,
            selected.importer,
            selected.lockfile,
            scope,
        ))
    }

    pub fn read_with_content(
        project_dir: &Path,
        scope: ImporterScope,
    ) -> Result<(Self, String), LockfileError> {
        let selected = crate::io::read_project_document(crate::io::project_view_root(project_dir))?;
        let set = Self::from_validated(selected.path, selected.importer, selected.lockfile, scope);
        Ok((set, selected.content))
    }

    pub fn from_validated(
        path: PathBuf,
        selected_importer: String,
        lockfile: ValidatedLockfile,
        scope: ImporterScope,
    ) -> Self {
        let root_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let covers_workspace = scope == ImporterScope::SelectedOrAllAtRoot
            && selected_importer == "."
            && lockfile.as_lockfile().has_workspace_projections();
        let importers = if covers_workspace {
            let mut keys = Vec::with_capacity(lockfile.as_lockfile().importers.len());
            if lockfile.as_lockfile().importers.contains_key(".") {
                keys.push(".".to_string());
            }
            for key in lockfile.as_lockfile().importers.keys() {
                if key != "." {
                    keys.push(key.clone());
                }
            }
            keys
        } else {
            vec![selected_importer.clone()]
        };
        Self {
            path,
            root_dir,
            selected_importer,
            lockfile,
            importers,
            covers_workspace,
        }
    }

    pub fn covers_workspace(&self) -> bool {
        self.covers_workspace
    }

    pub fn lockfile_path(&self) -> &Path {
        &self.path
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn selected_importer(&self) -> &str {
        &self.selected_importer
    }

    pub fn selected_dir(&self) -> PathBuf {
        self.importer_dir(&self.selected_importer)
    }

    pub fn importer_dir(&self, importer: &str) -> PathBuf {
        if importer == "." {
            self.root_dir.clone()
        } else {
            self.root_dir.join(importer)
        }
    }

    pub fn importers(&self) -> &[String] {
        &self.importers
    }

    pub fn retain_importers(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.importers.retain(|key| keep(key.as_str()));
    }

    pub fn full_lockfile(&self) -> &ValidatedLockfile {
        &self.lockfile
    }

    pub fn project(&self, key: &str) -> Result<Lockfile, LockfileError> {
        if key == "." {
            self.lockfile.project_root_importer()
        } else {
            self.lockfile.project_importer(key)
        }
    }

    pub fn distinct_packages(&self) -> Result<Vec<LockedPackage>, LockfileError> {
        let mut seen = HashSet::new();
        let mut distinct = Vec::new();
        for importer in &self.importers {
            let projected = self.project(importer)?;
            for pkg in projected.packages {
                let normalized_source = pkg
                    .source
                    .as_deref()
                    .map(|src| normalize_source_for_importer(importer, src));
                let key = (
                    pkg.name.clone(),
                    pkg.version.clone(),
                    normalized_source,
                    pkg.integrity.clone(),
                );
                if seen.insert(key) {
                    distinct.push(pkg);
                }
            }
        }
        Ok(distinct)
    }

    pub fn merge(&self) -> Result<MergedImporterLockfile, LockfileError> {
        if self.importers.is_empty() {
            let empty = Arc::new(self.lockfile.project_root_importer()?);
            return Ok(MergedImporterLockfile {
                lockfile: empty,
                roots: Vec::new(),
                members: Vec::new(),
            });
        }

        if self.importers.len() == 1 {
            let importer = &self.importers[0];
            let projected = Arc::new(self.project(importer)?);
            let package_index_map: Vec<usize> = (0..projected.packages.len()).collect();
            let roots = collect_importer_roots(importer, &projected, &package_index_map);
            let merged_lockfile = if self.covers_workspace && importer != "." {
                let any_source_changes = projected.packages.iter().any(|pkg| {
                    pkg.source.as_deref().is_some_and(|src| {
                        is_relative_local_source(src)
                            && normalize_source_for_importer(importer, src) != src
                    })
                });
                if any_source_changes {
                    let mut normalized = (*projected).clone();
                    for pkg in &mut normalized.packages {
                        pkg.source = pkg.source.as_deref().map(|src| {
                            if is_relative_local_source(src) {
                                normalize_source_for_importer(importer, src)
                            } else {
                                src.to_string()
                            }
                        });
                    }
                    Arc::new(normalized)
                } else {
                    Arc::clone(&projected)
                }
            } else {
                Arc::clone(&projected)
            };
            let members = vec![MergedMemberProjection {
                importer: importer.clone(),
                lockfile: projected,
                instance_id_remap: HashMap::new(),
                package_index_map,
            }];
            return Ok(MergedImporterLockfile {
                lockfile: merged_lockfile,
                roots,
                members,
            });
        }

        let mut merged = Lockfile {
            metadata: self.lockfile.as_lockfile().metadata.clone(),
            runtimes: self.lockfile.as_lockfile().runtimes.clone(),
            ..Default::default()
        };
        let mut local_key_index: HashMap<NodeLocalKey, Vec<usize>> = HashMap::new();
        let mut merged_by_instance: HashMap<PackageInstanceId, usize> = HashMap::new();
        let mut used_instance_ids: HashSet<PackageInstanceId> = HashSet::new();
        let mut all_roots: Vec<MergedRoot> = Vec::new();
        let mut members: Vec<MergedMemberProjection> = Vec::with_capacity(self.importers.len());

        let mut first_importer = true;
        let mut can_merge_root_importer_seeds = true;

        for importer in &self.importers {
            let projected = self.project(importer)?;
            let member_dir = self.importer_dir(importer);

            if first_importer {
                first_importer = false;
                merged.metadata.auto_isolated_peer_conflicts =
                    projected.metadata.auto_isolated_peer_conflicts;
                merged.metadata.scoped_peers = projected.metadata.scoped_peers;
                can_merge_root_importer_seeds = projected.packages.is_empty()
                    || projected.importers.get(".").is_some_and(|root_imp| {
                        !root_imp.dependencies.is_empty()
                            || !root_imp.dev_dependencies.is_empty()
                            || !root_imp.optional_dependencies.is_empty()
                            || !root_imp.peer_dependencies.is_empty()
                    });
                let mut package_index_map = Vec::with_capacity(projected.packages.len());
                for row in &projected.packages {
                    let local_key =
                        NodeLocalKey::from_row(importer, &member_dir, row, &projected.patches);
                    let merged_idx = merged.packages.len();
                    local_key_index
                        .entry(local_key)
                        .or_default()
                        .push(merged_idx);
                    if let Some(id) = row.instance_id {
                        used_instance_ids.insert(id);
                        merged_by_instance.insert(id, merged_idx);
                    }
                    let mut kept_row = row.clone();
                    kept_row.source = kept_row
                        .source
                        .as_deref()
                        .map(|src| normalize_source_for_importer(importer, src));
                    merged.packages.push(kept_row);
                    package_index_map.push(merged_idx);
                }
                merged.root_aliases = projected.root_aliases.clone();
                merged.root_resolutions = projected.root_resolutions.clone();
                merged.patches = projected.patches.clone();
                merged.catalogs = projected.catalogs.clone();
                merged.provenance = projected.provenance.clone();
                merged.removed_peers = projected.removed_peers.clone();
                if importer == "." {
                    merged.ambient_peer_installs = projected.ambient_peer_installs.clone();
                }
                if importer == "."
                    && let Some(snapshot) = projected.importers.get(".")
                {
                    merged.importers.insert(".".to_string(), snapshot.clone());
                } else if can_merge_root_importer_seeds
                    && let Some(snapshot) = projected.importers.get(".")
                {
                    merged.importers.insert(".".to_string(), snapshot.clone());
                }
                all_roots.extend(collect_importer_roots(
                    importer,
                    &projected,
                    &package_index_map,
                ));
                members.push(MergedMemberProjection {
                    importer: importer.clone(),
                    lockfile: Arc::new(projected),
                    instance_id_remap: HashMap::new(),
                    package_index_map,
                });
                continue;
            }

            let member_pkgs = &projected.packages;
            let member_local_keys: Vec<NodeLocalKey> = member_pkgs
                .iter()
                .map(|row| NodeLocalKey::from_row(importer, &member_dir, row, &projected.patches))
                .collect();
            let member_by_instance: HashMap<PackageInstanceId, usize> = member_pkgs
                .iter()
                .enumerate()
                .filter_map(|(idx, row)| row.instance_id.map(|id| (id, idx)))
                .collect();

            let mut candidates: Vec<Vec<usize>> = member_local_keys
                .iter()
                .map(|key| local_key_index.get(key).cloned().unwrap_or_default())
                .collect();

            let member_by_pin = build_pin_index(member_pkgs);
            let merged_by_pin = build_pin_index(&merged.packages);

            refine_bisimulation_candidates(
                member_pkgs,
                &member_by_instance,
                &merged.packages,
                &merged_by_instance,
                &member_by_pin,
                &merged_by_pin,
                &mut candidates,
            );
            while let Some(ambiguous) = candidates.iter().position(|c| c.len() > 1) {
                candidates[ambiguous].truncate(1);
                refine_bisimulation_candidates(
                    member_pkgs,
                    &member_by_instance,
                    &merged.packages,
                    &merged_by_instance,
                    &member_by_pin,
                    &merged_by_pin,
                    &mut candidates,
                );
            }

            let member_start = merged.packages.len();
            let mut package_index_map = vec![0usize; member_pkgs.len()];
            let mut member_id_remap: HashMap<PackageInstanceId, PackageInstanceId> = HashMap::new();

            for (idx, row) in member_pkgs.iter().enumerate() {
                if let Some(&kept_idx) = candidates[idx].first() {
                    merged.packages[kept_idx].optional &= row.optional;
                    if let (Some(orig_id), Some(kept_id)) =
                        (row.instance_id, merged.packages[kept_idx].instance_id)
                        && orig_id != kept_id
                    {
                        member_id_remap.insert(orig_id, kept_id);
                    }
                    package_index_map[idx] = kept_idx;
                    continue;
                }

                let mut kept_row = row.clone();
                kept_row.source = kept_row
                    .source
                    .as_deref()
                    .map(|src| normalize_source_for_importer(importer, src));
                if let Some(orig_id) = kept_row.instance_id
                    && !used_instance_ids.insert(orig_id)
                {
                    let mut attempt = 0_u32;
                    let disambiguated = loop {
                        let candidate =
                            disambiguate_member_instance_id(importer, orig_id, &kept_row, attempt);
                        if used_instance_ids.insert(candidate) {
                            break candidate;
                        }
                        attempt = attempt.saturating_add(1);
                    };
                    kept_row.instance_id = Some(disambiguated);
                    member_id_remap.insert(orig_id, disambiguated);
                }
                let kept_idx = merged.packages.len();
                if let Some(id) = kept_row.instance_id {
                    merged_by_instance.insert(id, kept_idx);
                }
                let local_key = member_local_keys[idx].clone();
                local_key_index.entry(local_key).or_default().push(kept_idx);
                merged.packages.push(kept_row);
                package_index_map[idx] = kept_idx;
            }

            if !member_id_remap.is_empty() {
                for row in &mut merged.packages[member_start..] {
                    for target_id in row.dependency_targets.values_mut() {
                        if let Some(&mapped) = member_id_remap.get(target_id) {
                            *target_id = mapped;
                        }
                    }
                    for target_id in row.peer_targets.values_mut() {
                        if let Some(&mapped) = member_id_remap.get(target_id) {
                            *target_id = mapped;
                        }
                    }
                }
            }

            for (key, value) in &projected.provenance {
                merged
                    .provenance
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
            for (key, value) in &projected.patches {
                merged
                    .patches
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
            for (cat, entries) in &projected.catalogs {
                let target = merged.catalogs.entry(cat.clone()).or_default();
                for (pkg_name, entry) in entries {
                    target
                        .entry(pkg_name.clone())
                        .or_insert_with(|| entry.clone());
                }
            }
            for (local, target) in &projected.root_aliases {
                merged
                    .root_aliases
                    .entry(local.clone())
                    .or_insert_with(|| target.clone());
            }
            for (consumer_id, peers) in &projected.removed_peers {
                let mapped_consumer = member_id_remap
                    .get(consumer_id)
                    .copied()
                    .unwrap_or(*consumer_id);
                let target = merged.removed_peers.entry(mapped_consumer).or_default();
                for peer in peers {
                    if !target.contains(peer) {
                        target.push(peer.clone());
                    }
                }
            }

            let mut inserted_root_resolutions: HashSet<&str> = HashSet::new();
            for (name, resolution) in &projected.root_resolutions {
                if !merged.root_resolutions.contains_key(name) {
                    let mut remapped = resolution.clone();
                    if let Some(id) = remapped.instance_id.as_mut()
                        && let Some(&mapped) = member_id_remap.get(id)
                    {
                        *id = mapped;
                    }
                    merged.root_resolutions.insert(name.clone(), remapped);
                    inserted_root_resolutions.insert(name.as_str());
                }
            }

            if can_merge_root_importer_seeds
                && let Some(member_importer) = projected.importers.get(".")
            {
                let root_importer = merged.importers.entry(".".to_string()).or_default();
                let can_seed = |name: &str, imp: &ImporterSnapshot| {
                    !(imp.dependencies.contains_key(name)
                        || imp.dev_dependencies.contains_key(name)
                        || imp.optional_dependencies.contains_key(name)
                        || imp.peer_dependencies.contains_key(name))
                        && (projected.root_resolutions.is_empty()
                            || inserted_root_resolutions.contains(name))
                };
                for (name, spec) in &member_importer.dependencies {
                    if can_seed(name, root_importer) {
                        root_importer
                            .dependencies
                            .insert(name.clone(), spec.clone());
                    }
                }
                for (name, spec) in &member_importer.optional_dependencies {
                    if can_seed(name, root_importer) {
                        root_importer
                            .optional_dependencies
                            .insert(name.clone(), spec.clone());
                    }
                }
                for (name, spec) in &member_importer.peer_dependencies {
                    if can_seed(name, root_importer) {
                        root_importer
                            .peer_dependencies
                            .insert(name.clone(), spec.clone());
                    }
                }
                for (name, spec) in &member_importer.dev_dependencies {
                    if can_seed(name, root_importer) {
                        root_importer
                            .dev_dependencies
                            .insert(name.clone(), spec.clone());
                    }
                }
            }

            all_roots.extend(collect_importer_roots(
                importer,
                &projected,
                &package_index_map,
            ));
            members.push(MergedMemberProjection {
                importer: importer.clone(),
                lockfile: Arc::new(projected),
                instance_id_remap: member_id_remap,
                package_index_map,
            });
        }

        Ok(MergedImporterLockfile {
            lockfile: Arc::new(merged),
            roots: all_roots,
            members,
        })
    }
}

pub fn disambiguate_member_instance_id(
    importer: &str,
    original: PackageInstanceId,
    row: &LockedPackage,
    attempt: u32,
) -> PackageInstanceId {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-workspace-member-instance-v1\0");
    hasher.update(importer.as_bytes());
    hasher.update(b"\0");
    hasher.update(original.as_bytes());
    hasher.update(attempt.to_le_bytes());
    PackageInstanceId::derive_from_path_digest(
        &row.name,
        &row.version,
        row.source.as_deref().unwrap_or(""),
        hasher.finalize().into(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NodeLocalKey {
    name: String,
    version: String,
    normalized_source: Option<String>,
    local_source_dir: Option<PathBuf>,
    patch_sha256: Option<String>,
    integrity: Option<String>,
    manifest_fingerprint: Option<String>,
    dependencies: Vec<String>,
    alias_dependencies: Vec<[String; 2]>,
    optional_dependencies: Vec<String>,
    peers: Vec<String>,
    peer_edges: Vec<lpm_common::PeerEdge>,
    os: Vec<String>,
    cpu: Vec<String>,
    libc: Vec<String>,
    node_engine: Option<String>,
    tarball: Option<String>,
    registry_signatures: Vec<LockedRegistrySignature>,
    registry_published_at: Option<String>,
    dep_target_keys: Vec<String>,
    peer_target_keys: Vec<String>,
}

impl NodeLocalKey {
    fn from_row(
        importer: &str,
        member_dir: &Path,
        row: &LockedPackage,
        patches: &LockfilePatches,
    ) -> Self {
        let local_source_dir = row
            .source
            .as_deref()
            .and_then(|src| Source::parse(src).ok())
            .and_then(|src| match src {
                Source::Directory { path } | Source::Link { path } => {
                    let joined = member_dir.join(path);
                    Some(joined.canonicalize().unwrap_or(joined))
                }
                _ => None,
            });
        let patch_sha256 = resolve_patch_sha256(patches, &row.name, &row.version);
        Self {
            name: row.name.clone(),
            version: row.version.clone(),
            normalized_source: row
                .source
                .as_deref()
                .map(|src| normalize_source_for_importer(importer, src)),
            local_source_dir,
            patch_sha256,
            integrity: row.integrity.clone(),
            manifest_fingerprint: row.manifest_fingerprint.clone(),
            dependencies: row.dependencies.clone(),
            alias_dependencies: row.alias_dependencies.clone(),
            optional_dependencies: row.optional_dependencies.clone(),
            peers: row.peers.clone(),
            peer_edges: row.peer_edges.clone(),
            os: row.os.clone(),
            cpu: row.cpu.clone(),
            libc: row.libc.clone(),
            node_engine: row.node_engine.clone(),
            tarball: row.tarball.clone(),
            registry_signatures: row.registry_signatures.clone(),
            registry_published_at: row.registry_published_at.clone(),
            dep_target_keys: row.dependency_targets.keys().cloned().collect(),
            peer_target_keys: row.peer_targets.keys().cloned().collect(),
        }
    }
}

fn resolve_patch_sha256(patches: &LockfilePatches, name: &str, version: &str) -> Option<String> {
    if patches.is_empty() {
        return None;
    }
    let exact_key = format!("{name}@{version}");
    if let Some(patch) = patches.get(&exact_key) {
        return Some(patch.sha256.clone());
    }
    let prefix = format!("{name}@");
    for (key, patch) in patches {
        if (key == name || key.starts_with(&prefix)) && patch.applied.contains_key(version) {
            return Some(patch.sha256.clone());
        }
    }
    None
}

fn is_relative_local_source(source: &str) -> bool {
    ["directory+", "link+", "tarball+file:"]
        .into_iter()
        .any(|prefix| {
            source
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.starts_with('/') && !rest.contains("://"))
        })
}

pub fn normalize_source_for_importer(importer: &str, source: &str) -> String {
    for prefix in ["directory+", "link+", "tarball+file:"] {
        if let Some(rest) = source.strip_prefix(prefix)
            && !rest.starts_with('/')
            && !rest.contains("://")
        {
            let joined = if importer == "." {
                rest.to_string()
            } else {
                format!("{importer}/{rest}")
            };
            return format!("{prefix}{}", normalize_posix_path(&joined));
        }
    }
    source.to_string()
}

fn normalize_posix_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if matches!(parts.last(), Some(prev) if *prev != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn refine_bisimulation_candidates(
    member_pkgs: &[LockedPackage],
    member_by_instance: &HashMap<PackageInstanceId, usize>,
    merged_pkgs: &[LockedPackage],
    merged_by_instance: &HashMap<PackageInstanceId, usize>,
    member_by_pin: &HashMap<(&str, &str), Vec<usize>>,
    merged_by_pin: &HashMap<(&str, &str), Vec<usize>>,
    candidates: &mut [Vec<usize>],
) {
    loop {
        let mut changed = false;
        for i in 0..member_pkgs.len() {
            if candidates[i].is_empty() {
                continue;
            }
            let pkg = &member_pkgs[i];
            let prev_len = candidates[i].len();
            let mut next = Vec::with_capacity(prev_len);
            for &j in &candidates[i] {
                let existing = &merged_pkgs[j];
                let ok = target_maps_compatible(
                    &pkg.dependency_targets,
                    &existing.dependency_targets,
                    member_by_instance,
                    merged_by_instance,
                    candidates,
                ) && target_maps_compatible(
                    &pkg.peer_targets,
                    &existing.peer_targets,
                    member_by_instance,
                    merged_by_instance,
                    candidates,
                ) && legacy_pins_compatible(
                    pkg,
                    existing,
                    member_by_pin,
                    merged_by_pin,
                    candidates,
                );
                if ok {
                    next.push(j);
                }
            }
            if next.len() != prev_len {
                candidates[i] = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn target_maps_compatible(
    member_targets: &BTreeMap<String, PackageInstanceId>,
    merged_targets: &BTreeMap<String, PackageInstanceId>,
    member_by_instance: &HashMap<PackageInstanceId, usize>,
    merged_by_instance: &HashMap<PackageInstanceId, usize>,
    candidates: &[Vec<usize>],
) -> bool {
    if member_targets.len() != merged_targets.len() {
        return false;
    }
    for (local, &member_target_id) in member_targets {
        let Some(&merged_target_id) = merged_targets.get(local) else {
            return false;
        };
        match (
            member_by_instance.get(&member_target_id),
            merged_by_instance.get(&merged_target_id),
        ) {
            (Some(&ti), Some(&tj)) => {
                if !candidates[ti].contains(&tj) {
                    return false;
                }
            }
            (None, None) => {
                if member_target_id != merged_target_id {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn build_pin_index(pkgs: &[LockedPackage]) -> HashMap<(&str, &str), Vec<usize>> {
    let mut index: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for (i, pkg) in pkgs.iter().enumerate() {
        index
            .entry((pkg.name.as_str(), pkg.version.as_str()))
            .or_default()
            .push(i);
    }
    index
}

fn legacy_pins_compatible(
    pkg: &LockedPackage,
    existing: &LockedPackage,
    member_by_pin: &HashMap<(&str, &str), Vec<usize>>,
    merged_by_pin: &HashMap<(&str, &str), Vec<usize>>,
    candidates: &[Vec<usize>],
) -> bool {
    if !pkg.dependency_targets.is_empty() || pkg.dependencies.is_empty() {
        return true;
    }
    let aliases: HashMap<&str, &str> = pkg
        .alias_dependencies
        .iter()
        .map(|[local, target]| (local.as_str(), target.as_str()))
        .collect();
    let _ = existing;
    for pin in &pkg.dependencies {
        let Some((local, version)) = split_pin(pin) else {
            continue;
        };
        let target_name = aliases.get(local).copied().unwrap_or(local);
        let member_targets = member_by_pin
            .get(&(target_name, version))
            .map_or(&[][..], Vec::as_slice);
        let merged_targets = merged_by_pin
            .get(&(target_name, version))
            .map_or(&[][..], Vec::as_slice);
        for &ti in member_targets {
            if !merged_targets.iter().any(|tj| candidates[ti].contains(tj)) {
                return false;
            }
        }
    }
    true
}

fn split_pin(pin: &str) -> Option<(&str, &str)> {
    let at = pin.rfind('@')?;
    if at == 0 || at + 1 >= pin.len() {
        return None;
    }
    Some((&pin[..at], &pin[at + 1..]))
}

fn collect_importer_roots(
    importer: &str,
    lockfile: &Lockfile,
    package_index_map: &[usize],
) -> Vec<MergedRoot> {
    let by_instance: HashMap<PackageInstanceId, usize> = lockfile
        .packages
        .iter()
        .enumerate()
        .filter_map(|(idx, pkg)| pkg.instance_id.map(|id| (id, idx)))
        .collect();
    let exact_roots = lockfile
        .root_resolutions
        .values()
        .any(|res| res.instance_id.is_some());

    let mut seeds: BTreeMap<String, MergedRootScope> = BTreeMap::new();
    if let Some(snapshot) = lockfile.importers.get(".") {
        for name in snapshot.dependencies.keys() {
            seeds.insert(name.clone(), MergedRootScope::Required);
        }
        for name in snapshot.peer_dependencies.keys() {
            seeds.insert(name.clone(), MergedRootScope::Required);
        }
        for name in snapshot.optional_dependencies.keys() {
            seeds
                .entry(name.clone())
                .and_modify(|s| *s = (*s).max(MergedRootScope::Optional))
                .or_insert(MergedRootScope::Optional);
        }
        for name in snapshot.dev_dependencies.keys() {
            seeds.entry(name.clone()).or_insert(MergedRootScope::Dev);
        }
    }

    let mut roots = Vec::with_capacity(seeds.len().max(lockfile.root_resolutions.len()));
    let mut emitted_locals = HashSet::new();

    for (local_name, scope) in &seeds {
        let member_idx = resolve_member_root_index(local_name, lockfile, &by_instance, exact_roots);
        if let Some(idx) = member_idx {
            emitted_locals.insert(local_name.clone());
            roots.push(MergedRoot {
                importer: importer.to_string(),
                local_name: local_name.clone(),
                package_index: package_index_map[idx],
                scope: *scope,
            });
        }
    }

    for (local_name, resolution) in &lockfile.root_resolutions {
        if emitted_locals.contains(local_name) {
            continue;
        }
        if let Some(idx) = resolve_root_resolution(resolution, lockfile, &by_instance) {
            let scope = if lockfile.packages[idx].optional {
                MergedRootScope::Optional
            } else {
                MergedRootScope::Required
            };
            roots.push(MergedRoot {
                importer: importer.to_string(),
                local_name: local_name.clone(),
                package_index: package_index_map[idx],
                scope,
            });
        }
    }

    roots
}

fn resolve_member_root_index(
    local_name: &str,
    lockfile: &Lockfile,
    by_instance: &HashMap<PackageInstanceId, usize>,
    exact_roots: bool,
) -> Option<usize> {
    if let Some(resolution) = lockfile.root_resolutions.get(local_name) {
        return resolve_root_resolution(resolution, lockfile, by_instance);
    }
    if exact_roots {
        return None;
    }
    let target_name = lockfile
        .root_aliases
        .get(local_name)
        .map_or(local_name, String::as_str);
    lockfile
        .packages
        .iter()
        .position(|pkg| pkg.name == target_name)
}

fn resolve_root_resolution(
    resolution: &LockedRootResolution,
    lockfile: &Lockfile,
    by_instance: &HashMap<PackageInstanceId, usize>,
) -> Option<usize> {
    if let Some(id) = resolution.instance_id {
        return by_instance.get(&id).copied();
    }
    lockfile.packages.iter().position(|pkg| {
        pkg.name == resolution.package
            && pkg.version == resolution.version
            && pkg.source == resolution.source
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LOCKFILE_VERSION, LockfileMetadata};

    const VALID_INTEGRITY_A: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    const VALID_INTEGRITY_B: &str = "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA==";

    fn make_instance_id(name: &str, version: &str, path: &str) -> PackageInstanceId {
        let digest: [u8; 32] = Sha256::digest(path.as_bytes()).into();
        PackageInstanceId::derive_from_path_digest(
            name,
            version,
            "registry+https://registry.npmjs.org",
            digest,
        )
    }

    fn make_pkg(name: &str, version: &str, path: &str) -> LockedPackage {
        let integrity = if version.starts_with('2') {
            VALID_INTEGRITY_B
        } else {
            VALID_INTEGRITY_A
        };
        LockedPackage {
            instance_id: Some(make_instance_id(name, version, path)),
            name: name.to_string(),
            version: version.to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some(integrity.to_string()),
            ..Default::default()
        }
    }

    fn make_standalone(
        packages: Vec<LockedPackage>,
        deps: &[(&str, &str, usize, MergedRootScope)],
    ) -> Lockfile {
        let mut lockfile = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: LOCKFILE_VERSION,
                resolved_with: Some("pubgrub".to_string()),
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            ..Default::default()
        };
        let mut snapshot = ImporterSnapshot::default();
        for &(local, spec, idx, scope) in deps {
            match scope {
                MergedRootScope::Required => {
                    snapshot.dependencies.insert(local.into(), spec.into());
                }
                MergedRootScope::Optional => {
                    snapshot
                        .optional_dependencies
                        .insert(local.into(), spec.into());
                }
                MergedRootScope::Dev => {
                    snapshot.dev_dependencies.insert(local.into(), spec.into());
                }
            }
            let pkg = &packages[idx];
            lockfile.root_resolutions.insert(
                local.into(),
                LockedRootResolution {
                    instance_id: pkg.instance_id,
                    package: pkg.name.clone(),
                    version: pkg.version.clone(),
                    source: pkg.source.clone(),
                },
            );
        }
        lockfile.importers.insert(".".into(), snapshot);
        lockfile.packages = packages;
        lockfile
    }

    fn build_union(entries: Vec<(&str, Lockfile)>) -> ValidatedLockfile {
        let mut union = Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: LOCKFILE_VERSION,
                resolved_with: Some("pubgrub".to_string()),
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            ..Default::default()
        };
        for (importer, standalone) in entries {
            union.absorb_importer(importer, standalone).unwrap();
        }
        let toml = union.to_toml().unwrap();
        ValidatedLockfile::from_toml(&toml).unwrap()
    }

    #[test]
    fn selected_or_all_at_root_expands_at_root_and_stays_scoped_in_member() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path();
        std::fs::create_dir_all(ws.join("packages/a")).unwrap();
        std::fs::create_dir_all(ws.join("packages/b")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("packages/a/package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("packages/b/package.json"),
            r#"{"name":"b","version":"1.0.0","dependencies":{"beta":"^1.0.0"}}"#,
        )
        .unwrap();

        let alpha = make_pkg("alpha", "1.0.0", "node_modules/alpha");
        let beta = make_pkg("beta", "1.0.0", "node_modules/beta");
        let union = build_union(vec![
            (
                "packages/a",
                make_standalone(
                    vec![alpha],
                    &[("alpha", "^1.0.0", 0, MergedRootScope::Required)],
                ),
            ),
            (
                "packages/b",
                make_standalone(
                    vec![beta],
                    &[("beta", "^1.0.0", 0, MergedRootScope::Required)],
                ),
            ),
        ]);
        union
            .as_lockfile()
            .write_to_file(&ws.join("lpm.lock"))
            .unwrap();

        // Union lockfile without "." importer still expands at workspace root.
        let at_root = ImporterSet::read(ws, ImporterScope::SelectedOrAllAtRoot).unwrap();
        assert!(at_root.covers_workspace());
        assert_eq!(at_root.importers(), &["packages/a", "packages/b"]);
        let distinct = at_root.distinct_packages().unwrap();
        let names: Vec<_> = distinct.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);

        // Selected scope at root keeps only "." (empty projection).
        let root_only = ImporterSet::read(ws, ImporterScope::Selected).unwrap();
        assert!(!root_only.covers_workspace());
        assert_eq!(root_only.importers(), &["."]);
        assert!(root_only.distinct_packages().unwrap().is_empty());

        // Inside member: SelectedOrAllAtRoot keeps ONLY that member's view.
        let in_member =
            ImporterSet::read(&ws.join("packages/a"), ImporterScope::SelectedOrAllAtRoot).unwrap();
        assert!(!in_member.covers_workspace());
        assert_eq!(in_member.importers(), &["packages/a"]);
        let member_pkgs = in_member.distinct_packages().unwrap();
        assert_eq!(member_pkgs.len(), 1);
        assert_eq!(member_pkgs[0].name, "alpha");
    }

    #[test]
    fn merge_preserves_distinct_root_versions_across_members() {
        let react18 = make_pkg("react", "18.2.0", "node_modules/react");
        let react19 = make_pkg("react", "19.0.0", "node_modules/react");
        let union = build_union(vec![
            (
                "packages/a",
                make_standalone(
                    vec![react18],
                    &[("react", "^18.0.0", 0, MergedRootScope::Required)],
                ),
            ),
            (
                "packages/b",
                make_standalone(
                    vec![react19],
                    &[("react", "^19.0.0", 0, MergedRootScope::Required)],
                ),
            ),
        ]);
        let set = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union,
            ImporterScope::SelectedOrAllAtRoot,
        );
        let merged = set.merge().unwrap();
        assert_eq!(merged.lockfile.packages.len(), 2);
        assert_eq!(merged.roots.len(), 2);
        let root_versions: Vec<_> = merged
            .roots
            .iter()
            .map(|r| {
                (
                    r.importer.as_str(),
                    r.local_name.as_str(),
                    merged.lockfile.packages[r.package_index].version.as_str(),
                )
            })
            .collect();
        assert_eq!(
            root_versions,
            vec![
                ("packages/a", "react", "18.2.0"),
                ("packages/b", "react", "19.0.0"),
            ]
        );
    }

    #[test]
    fn merge_does_not_collapse_nodes_with_different_transitive_targets() {
        let leaf1 = make_pkg("leaf", "1.0.0", "node_modules/leaf");
        let mut sub_a = make_pkg("sub", "1.0.0", "node_modules/sub");
        sub_a.dependencies = vec!["leaf@1.0.0".into()];
        sub_a
            .dependency_targets
            .insert("leaf".into(), leaf1.instance_id.unwrap());
        let mut mid_a = make_pkg("mid", "1.0.0", "node_modules/mid");
        mid_a.dependencies = vec!["sub@1.0.0".into()];
        mid_a
            .dependency_targets
            .insert("sub".into(), sub_a.instance_id.unwrap());

        let leaf2 = make_pkg("leaf", "2.0.0", "node_modules/leaf");
        let mut sub_b = make_pkg("sub", "1.0.0", "node_modules/sub");
        sub_b.dependencies = vec!["leaf@2.0.0".into()];
        sub_b
            .dependency_targets
            .insert("leaf".into(), leaf2.instance_id.unwrap());
        let mut mid_b = make_pkg("mid", "1.0.0", "node_modules/mid");
        mid_b.dependencies = vec!["sub@1.0.0".into()];
        mid_b
            .dependency_targets
            .insert("sub".into(), sub_b.instance_id.unwrap());

        let union = build_union(vec![
            (
                "packages/a",
                make_standalone(
                    vec![leaf1, mid_a, sub_a],
                    &[("mid", "^1.0.0", 1, MergedRootScope::Required)],
                ),
            ),
            (
                "packages/b",
                make_standalone(
                    vec![leaf2, mid_b, sub_b],
                    &[("mid", "^1.0.0", 1, MergedRootScope::Required)],
                ),
            ),
        ]);
        let set = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union,
            ImporterScope::SelectedOrAllAtRoot,
        );
        let merged = set.merge().unwrap();
        let by_id: HashMap<_, _> = merged
            .lockfile
            .packages
            .iter()
            .filter_map(|p| p.instance_id.map(|id| (id, p)))
            .collect();

        assert_eq!(merged.roots.len(), 2);
        let mut leaf_versions_by_importer = BTreeMap::new();
        for root in &merged.roots {
            let mid = &merged.lockfile.packages[root.package_index];
            let sub_id = mid.dependency_targets.get("sub").expect("mid -> sub");
            let sub = by_id[sub_id];
            let leaf_id = sub.dependency_targets.get("leaf").expect("sub -> leaf");
            let leaf = by_id[leaf_id];
            leaf_versions_by_importer.insert(root.importer.clone(), leaf.version.clone());
        }
        assert_eq!(
            leaf_versions_by_importer
                .get("packages/a")
                .map(String::as_str),
            Some("1.0.0")
        );
        assert_eq!(
            leaf_versions_by_importer
                .get("packages/b")
                .map(String::as_str),
            Some("2.0.0")
        );
        assert_eq!(
            merged
                .lockfile
                .packages
                .iter()
                .filter(|p| p.name == "mid")
                .count(),
            2
        );
    }

    #[test]
    fn merge_collapses_identical_cyclic_subgraphs() {
        let mut x_a = make_pkg("x", "1.0.0", "node_modules/x");
        let mut y_a = make_pkg("y", "1.0.0", "node_modules/y");
        x_a.dependencies = vec!["y@1.0.0".into()];
        x_a.dependency_targets
            .insert("y".into(), y_a.instance_id.unwrap());
        y_a.dependencies = vec!["x@1.0.0".into()];
        y_a.dependency_targets
            .insert("x".into(), x_a.instance_id.unwrap());

        let x_b = x_a.clone();
        let y_b = y_a.clone();

        let union = build_union(vec![
            (
                "packages/a",
                make_standalone(
                    vec![x_a, y_a],
                    &[("x", "^1.0.0", 0, MergedRootScope::Required)],
                ),
            ),
            (
                "packages/b",
                make_standalone(
                    vec![x_b, y_b],
                    &[("x", "^1.0.0", 0, MergedRootScope::Required)],
                ),
            ),
        ]);
        let set = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union,
            ImporterScope::SelectedOrAllAtRoot,
        );
        let merged = set.merge().unwrap();
        assert_eq!(merged.lockfile.packages.len(), 2);
        assert_eq!(merged.roots.len(), 2);
        assert_eq!(merged.roots[0].package_index, merged.roots[1].package_index);
    }

    #[test]
    fn merge_keeps_patched_and_unpatched_and_distinct_local_sources_separate() {
        let pkg_a = make_pkg("shared", "1.0.0", "node_modules/shared");
        let pkg_b = pkg_a.clone();
        let mut lf_a = make_standalone(
            vec![pkg_a.clone()],
            &[("shared", "^1.0.0", 0, MergedRootScope::Required)],
        );
        lf_a.patches.insert(
            "shared@1.0.0".to_string(),
            crate::LockfilePatch {
                path: "patches/shared@1.0.0.patch".to_string(),
                sha256: "sha256-0000000000000000000000000000000000000000000000000000000000000001"
                    .to_string(),
                original_integrity: pkg_a.integrity,
                applied: BTreeMap::new(),
            },
        );
        let lf_b = make_standalone(
            vec![pkg_b.clone()],
            &[("shared", "^1.0.0", 0, MergedRootScope::Required)],
        );

        let union = build_union(vec![("packages/a", lf_a), ("packages/b", lf_b)]);
        let set = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union,
            ImporterScope::SelectedOrAllAtRoot,
        );
        let merged = set.merge().unwrap();
        assert_eq!(
            merged.lockfile.packages.len(),
            2,
            "patched and unpatched copies of shared@1.0.0 must not collapse"
        );
        assert_ne!(
            merged.roots[0].package_index, merged.roots[1].package_index,
            "patched and unpatched roots must point to distinct package entries"
        );
        let b_orig_id = pkg_b.instance_id.unwrap();
        let b_remapped_id = merged.remapped_instance_id("packages/b", b_orig_id);
        assert_ne!(
            b_remapped_id, b_orig_id,
            "colliding member instance id must be remapped to a distinct merged id"
        );
        assert_eq!(
            merged.lockfile.packages[merged.roots[1].package_index].instance_id,
            Some(b_remapped_id)
        );

        // Distinct relative local sources (`./local` in packages/a vs packages/b) must also
        // stay distinct in `distinct_packages()` and `merge()`.
        let mut loc_a = make_pkg("local-pkg", "1.0.0", "node_modules/local-pkg");
        loc_a.source = Some("directory+./local".to_string());
        loc_a.integrity = None;
        loc_a.manifest_fingerprint = Some(
            "sha256-1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        );
        let mut loc_b = make_pkg("local-pkg", "1.0.0", "node_modules/local-pkg");
        loc_b.source = Some("directory+./local".to_string());
        loc_b.integrity = None;
        loc_b.manifest_fingerprint = Some(
            "sha256-1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        );
        let union_loc = build_union(vec![
            (
                "packages/a",
                make_standalone(
                    vec![loc_a],
                    &[("local-pkg", "file:./local", 0, MergedRootScope::Required)],
                ),
            ),
            (
                "packages/b",
                make_standalone(
                    vec![loc_b],
                    &[("local-pkg", "file:./local", 0, MergedRootScope::Required)],
                ),
            ),
        ]);
        let set_loc = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union_loc,
            ImporterScope::SelectedOrAllAtRoot,
        );
        assert_eq!(
            set_loc.distinct_packages().unwrap().len(),
            2,
            "distinct relative directory sources in different members must not collapse"
        );
        assert_eq!(set_loc.merge().unwrap().lockfile.packages.len(), 2);
    }

    #[test]
    fn single_non_root_importer_merge_normalizes_relative_sources_and_keeps_registry_zero_copy() {
        // Case 1: Single non-root importer union lockfile with a relative local dependency.
        let mut local_pkg = make_pkg("shared-local", "1.0.0", "node_modules/shared-local");
        local_pkg.source = Some("directory+../../shared".to_string());
        local_pkg.integrity = None;
        local_pkg.manifest_fingerprint = Some(
            "sha256-2222222222222222222222222222222222222222222222222222222222222222".to_string(),
        );
        let union_local = build_union(vec![(
            "packages/a",
            make_standalone(
                vec![local_pkg],
                &[(
                    "shared-local",
                    "file:../../shared",
                    0,
                    MergedRootScope::Required,
                )],
            ),
        )]);
        let set_local = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union_local,
            ImporterScope::SelectedOrAllAtRoot,
        );
        assert!(set_local.covers_workspace());
        assert_eq!(set_local.importers(), &["packages/a"]);
        let merged_local = set_local.merge().unwrap();
        assert_eq!(
            merged_local.lockfile.packages[0].source.as_deref(),
            Some("directory+shared"),
            "merged lockfile must normalize single non-root importer relative source to workspace root"
        );
        assert_eq!(
            merged_local.members[0].lockfile.packages[0]
                .source
                .as_deref(),
            Some("directory+../../shared"),
            "member projection lockfile must preserve its own member-relative source"
        );

        // Case 2: Single non-root importer union lockfile with only registry packages stays zero-copy.
        let reg_pkg = make_pkg("chalk", "5.3.0", "node_modules/chalk");
        let union_reg = build_union(vec![(
            "packages/a",
            make_standalone(
                vec![reg_pkg],
                &[("chalk", "^5.3.0", 0, MergedRootScope::Required)],
            ),
        )]);
        let set_reg = ImporterSet::from_validated(
            PathBuf::from("/ws/lpm.lock"),
            ".".into(),
            union_reg,
            ImporterScope::SelectedOrAllAtRoot,
        );
        let merged_reg = set_reg.merge().unwrap();
        assert!(
            Arc::ptr_eq(&merged_reg.lockfile, &merged_reg.members[0].lockfile),
            "single non-root importer with no relative local sources must remain zero-copy"
        );
    }
}
