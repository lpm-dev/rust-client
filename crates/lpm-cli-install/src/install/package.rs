use super::*;

/// Source-string compound key for fetch-phase bookkeeping maps
/// (`FetchCoordinator`, `v2_target_by_key`, `integrity_map`, `fresh_urls`).
///
/// Encodes `"name\x00version\x00source"` — unique across all source kinds
/// without the SHA-256 computation that [`lpm_lockfile::PackageKey`] requires.
/// `name`, `version`, and `source` strings cannot contain `\x00`.
#[inline]
pub(super) fn install_pkg_key(p: &InstallPackage) -> String {
    let mut k = String::with_capacity(p.name.len() + 1 + p.version.len() + 1 + p.source.len());
    k.push_str(&p.name);
    k.push('\x00');
    k.push_str(&p.version);
    k.push('\x00');
    k.push_str(&p.source);
    k
}

fn append_unique_strings(dst: &mut Vec<String>, src: impl IntoIterator<Item = String>) {
    let mut seen: HashSet<String> = dst.iter().cloned().collect();
    for value in src {
        if seen.insert(value.clone()) {
            dst.push(value);
        }
    }
}

fn append_unique_pairs_by_left(dst: &mut Vec<(String, String)>, src: Vec<(String, String)>) {
    let mut seen: HashSet<String> = dst.iter().map(|(left, _)| left.clone()).collect();
    for (left, right) in src {
        if seen.insert(left.clone()) {
            dst.push((left, right));
        }
    }
}

fn append_unique_peer_edges(dst: &mut Vec<lpm_common::PeerEdge>, src: Vec<lpm_common::PeerEdge>) {
    let mut seen: HashSet<String> = dst.iter().map(|edge| edge.local_name.clone()).collect();
    for edge in src {
        if seen.insert(edge.local_name.clone()) {
            dst.push(edge);
        }
    }
}

fn normalize_implicit_root_links(pkg: &mut InstallPackage) {
    if pkg.root_link_names.is_none() && pkg.is_direct {
        pkg.root_link_names = Some(vec![pkg.name.clone()]);
    }
}

fn merge_install_package(dst: &mut InstallPackage, mut src: InstallPackage) {
    normalize_implicit_root_links(dst);
    normalize_implicit_root_links(&mut src);

    match (&mut dst.root_link_names, src.root_link_names) {
        (Some(dst_names), Some(src_names)) => append_unique_strings(dst_names, src_names),
        (None, Some(src_names)) => dst.root_link_names = Some(src_names),
        (Some(_), None) | (None, None) => {}
    }

    // Recorded slots stay recorded only while they cover every dependency
    // slot the merged package has: a copy whose slots aren't recorded, with a
    // dependency the other copy doesn't record, leaves them unknown.
    let covers = |known: &[(String, String)], unknown: &[(String, String)]| {
        unknown
            .iter()
            .all(|(slot, _)| known.iter().any(|(known_slot, _)| known_slot == slot))
    };
    let optional_dependencies = match (
        dst.optional_dependencies.take(),
        src.optional_dependencies.take(),
    ) {
        (Some(dst_names), Some(src_names)) if dst_names.is_empty() => Some(src_names),
        (Some(mut dst_names), Some(src_names)) => {
            if !src_names.is_empty() {
                append_unique_strings(&mut dst_names, src_names);
                dst_names.sort_unstable();
            }
            Some(dst_names)
        }
        (Some(dst_names), None) => {
            covers(&dst.dependencies, &src.dependencies).then_some(dst_names)
        }
        (None, Some(src_names)) => {
            covers(&src.dependencies, &dst.dependencies).then_some(src_names)
        }
        (None, None) => None,
    };
    append_unique_pairs_by_left(&mut dst.dependencies, src.dependencies);
    dst.optional_dependencies = optional_dependencies;
    for (local, target) in src.dependency_targets {
        dst.dependency_targets.entry(local).or_insert(target);
    }
    for (alias, target) in src.aliases {
        dst.aliases.entry(alias).or_insert(target);
    }
    append_unique_peer_edges(&mut dst.peers, src.peers);
    for (local, target) in src.peer_targets {
        dst.peer_targets.entry(local).or_insert(target);
    }

    dst.is_direct |= src.is_direct;
    dst.is_lpm |= src.is_lpm;
    dst.optional &= src.optional;
    if dst.integrity.is_none() {
        dst.integrity = src.integrity;
    }
    dst.unpacked_size = dst.unpacked_size.max(src.unpacked_size);
    // `validate_exact_edge_merge` refused two different fingerprints.
    if dst.manifest_fingerprint.is_none() {
        dst.manifest_fingerprint = src.manifest_fingerprint;
    }
    if dst.registry_signatures.is_empty() {
        dst.registry_signatures = src.registry_signatures;
    }
    if dst.registry_published_at.is_none() {
        dst.registry_published_at = src.registry_published_at;
    }
    dst.registry_publish_time_old_by_modified |= src.registry_publish_time_old_by_modified;
    if dst.packument_modified.is_none() {
        dst.packument_modified = src.packument_modified;
    }
    if dst.platform.is_none() {
        dst.platform = src.platform;
    }
    if dst.node_engine.is_none() {
        dst.node_engine = src.node_engine;
    }
    if dst.tarball_url.is_none() {
        dst.tarball_url = src.tarball_url;
    }
    dst.metadata_checked_for_tarball |= src.metadata_checked_for_tarball;
}

#[derive(Default)]
struct LocalArtifactInstances {
    exact: Option<lpm_common::PackageInstanceId>,
    ambiguous: bool,
    generic: Option<lpm_common::PackageInstanceId>,
}

fn local_artifact_instance_remaps(
    packages: &[InstallPackage],
) -> HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId> {
    let mut instances_by_artifact: HashMap<String, LocalArtifactInstances> =
        HashMap::with_capacity(packages.len());
    for package in packages {
        if !matches!(
            package.source_kind(),
            Ok(lpm_lockfile::Source::Directory { .. })
        ) {
            continue;
        }
        let instance_id = install_package_instance_id(package);
        let generic = lpm_common::PackageInstanceId::derive(
            &package.name,
            &package.version,
            &package.source,
            "legacy-artifact-instance",
        );
        let instances = instances_by_artifact
            .entry(install_pkg_key(package))
            .or_default();
        if instance_id == generic {
            instances.generic = Some(generic);
        } else if instances.exact.is_some_and(|exact| exact != instance_id) {
            instances.ambiguous = true;
        } else {
            instances.exact = Some(instance_id);
        }
    }

    instances_by_artifact
        .into_values()
        .filter_map(|instances| {
            (!instances.ambiguous).then_some((instances.generic?, instances.exact?))
        })
        .collect()
}

fn install_package_instance_id(package: &InstallPackage) -> lpm_common::PackageInstanceId {
    package.instance_id.unwrap_or_else(|| {
        lpm_common::PackageInstanceId::derive(
            &package.name,
            &package.version,
            &package.source,
            "legacy-artifact-instance",
        )
    })
}

fn remapped_instance_id(
    instance_id: lpm_common::PackageInstanceId,
    local_instance_remaps: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
) -> lpm_common::PackageInstanceId {
    local_instance_remaps
        .get(&instance_id)
        .copied()
        .unwrap_or(instance_id)
}

fn validate_exact_edge_merge(
    packages: &[InstallPackage],
    local_instance_remaps: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
) -> Result<(), LpmError> {
    let mut dependency_targets = HashMap::with_capacity(packages.len());
    let mut peer_targets = HashMap::with_capacity(packages.len());
    let mut manifest_fingerprints = HashMap::with_capacity(packages.len());

    for package in packages {
        let package_id =
            remapped_instance_id(install_package_instance_id(package), local_instance_remaps);
        // One package recorded from two manifests (a linked member's and a
        // copy's) would lock whichever row came first.
        if let Some(fingerprint) = package.manifest_fingerprint.as_deref()
            && let Some(previous) = manifest_fingerprints.insert(package_id, fingerprint)
            && previous != fingerprint
        {
            return Err(LpmError::Internal(format!(
                "resolved package graph records {}@{} from {} with two different manifests: {previous} and {fingerprint}",
                package.name,
                package.version,
                lpm_common::sanitize_terminal_inline(&package.source),
            )));
        }
        for (local_name, target) in &package.dependency_targets {
            let target = remapped_instance_id(*target, local_instance_remaps);
            if let Some(previous) =
                dependency_targets.insert((package_id, local_name.as_str()), target)
                && previous != target
            {
                return Err(LpmError::Internal(format!(
                    "resolved package graph has conflicting exact dependency targets for {}@{} instance {package_id}, local name {local_name:?}: {previous} and {target}",
                    package.name, package.version,
                )));
            }
        }
        for (local_name, target) in &package.peer_targets {
            let target = remapped_instance_id(*target, local_instance_remaps);
            if let Some(previous) = peer_targets.insert((package_id, local_name.as_str()), target)
                && previous != target
            {
                return Err(LpmError::Internal(format!(
                    "resolved package graph has conflicting exact peer targets for {}@{} instance {package_id}, local name {local_name:?}: {previous} and {target}",
                    package.name, package.version,
                )));
            }
        }
    }

    Ok(())
}

fn synchronize_exact_edge_metadata(packages: &mut [InstallPackage]) {
    let mut metadata_by_instance = HashMap::with_capacity(packages.len());
    for package in packages.iter() {
        let Some(instance_id) = package.instance_id else {
            continue;
        };
        metadata_by_instance.insert(
            instance_id,
            (
                package.name.clone(),
                package.version.clone(),
                package.wrapper_id_for_source(),
            ),
        );
    }

    for package in packages {
        for (local_name, instance_id) in &package.dependency_targets {
            let Some((target_name, target_version, target_wrapper_id)) =
                metadata_by_instance.get(instance_id)
            else {
                continue;
            };
            if let Some((_, target)) = package
                .dependencies
                .iter_mut()
                .find(|(local, _)| local == local_name)
            {
                target.clone_from(target_wrapper_id.as_ref().unwrap_or(target_version));
                if local_name == target_name {
                    package.aliases.remove(local_name);
                } else {
                    package
                        .aliases
                        .insert(local_name.clone(), target_name.clone());
                }
            }
        }
        for peer in &mut package.peers {
            let Some(instance_id) = package.peer_targets.get(&peer.local_name) else {
                continue;
            };
            let Some((target_name, target_version, target_wrapper_id)) =
                metadata_by_instance.get(instance_id)
            else {
                continue;
            };
            peer.target_name.clone_from(target_name);
            peer.target_version.clone_from(target_version);
            peer.target_wrapper_id.clone_from(target_wrapper_id);
        }
    }
}

pub(super) fn dedupe_install_packages_by_identity(
    packages: &mut Vec<InstallPackage>,
) -> Result<(), LpmError> {
    if packages.len() < 2 {
        ensure_install_package_instance_ids(packages);
        return Ok(());
    }

    let local_instance_remaps = local_artifact_instance_remaps(packages);
    validate_exact_edge_merge(packages, &local_instance_remaps)?;
    ensure_install_package_instance_ids(packages);
    for package in packages.iter_mut() {
        if let Some(instance_id) = package.instance_id.as_mut()
            && let Some(exact) = local_instance_remaps.get(instance_id)
        {
            *instance_id = *exact;
        }
        for target in package.dependency_targets.values_mut() {
            if let Some(exact) = local_instance_remaps.get(target) {
                *target = *exact;
            }
        }
        for target in package.peer_targets.values_mut() {
            if let Some(exact) = local_instance_remaps.get(target) {
                *target = *exact;
            }
        }
    }

    let mut index_by_key: HashMap<lpm_common::PackageInstanceId, usize> =
        HashMap::with_capacity(packages.len());
    let mut first_duplicate = None;
    for (index, package) in packages.iter().enumerate() {
        let key = package
            .instance_id
            .expect("package instance id assigned immediately above");
        if index_by_key.contains_key(&key) {
            first_duplicate = Some(index);
            break;
        }
        index_by_key.insert(key, index);
    }
    if let Some(split_at) = first_duplicate {
        let tail = packages.split_off(split_at);
        for package in tail {
            let key = package
                .instance_id
                .expect("package instance id assigned immediately above");
            if let Some(existing_index) = index_by_key.get(&key).copied() {
                merge_install_package(&mut packages[existing_index], package);
            } else {
                index_by_key.insert(key, packages.len());
                packages.push(package);
            }
        }
    }
    synchronize_exact_edge_metadata(packages);
    Ok(())
}

pub(super) fn ensure_install_package_instance_ids(packages: &mut [InstallPackage]) {
    for package in packages {
        if package.instance_id.is_none() {
            package.instance_id = Some(lpm_common::PackageInstanceId::derive(
                &package.name,
                &package.version,
                &package.source,
                "legacy-artifact-instance",
            ));
        }
    }
}

/// Lightweight representation of a resolved package for the install pipeline.
/// Used both for fresh resolution results and lockfile-restored packages.
#[derive(Debug, Clone)]
pub(super) struct InstallPackage {
    /// Exact package-instance identity. `None` is permitted only while older
    /// source resolvers are assembling a graph; normalization assigns it
    /// before deduplication, persistence, or linking.
    pub(super) instance_id: Option<lpm_common::PackageInstanceId>,
    pub(super) name: String,
    pub(super) version: String,
    /// Source registry for lockfile
    pub(super) source: String,
    /// Dependencies: (dep_name_in_parent, dep_version). The name is the
    /// LOCAL label THIS package uses for the dep in its own `package.json`
    pub(super) dependencies: Vec<(String, String)>,
    /// Exact graph target for each manifest-local dependency name.
    pub(super) dependency_targets: HashMap<String, lpm_common::PackageInstanceId>,
    /// npm alias edges declared by this package: local dep name -> canonical target name.
    pub(super) aliases: HashMap<String, String>,
    /// Local names of the dependency slots this package declares in
    /// `optionalDependencies`, sorted; `None` for a row of a lockfile that
    /// predates the record.
    pub(super) optional_dependencies: Option<Vec<String>>,
    pub(super) root_link_names: Option<Vec<String>>,
    /// Whether this is a direct dependency of the root project
    pub(super) is_direct: bool,
    /// Whether this is an LPM package (for tarball fetching)
    pub(super) is_lpm: bool,
    /// Resolved peer edges in scope for this package instance, including
    /// local slot, canonical target, exact version, and source identity.
    /// Sorted by local name for deterministic GraphKey hashing.
    ///
    /// Carried verbatim from the resolver's
    /// [`lpm_resolver::ResolvedPackage::peers`] field. The v2 linker
    /// uses this to (a) synthesize peer-edge siblings inside each
    /// link entry without re-reading package.json, and (b) fold the
    /// peer-context into [`lpm_store::v2::GraphKey`] so two projects
    /// with the same edge graph but different peer pinning produce
    /// distinct keys (design cross-project sharing
    /// invariant). v1 ignores this field — its relative-symlink
    /// wrappers walk up to the project root for peers, so threading
    /// is informational under v1.
    pub(super) peers: Vec<lpm_common::PeerEdge>,
    /// Exact graph target for each manifest-local peer name.
    pub(super) peer_targets: HashMap<String, lpm_common::PackageInstanceId>,
    /// SRI integrity hash for verification (e.g. "sha512-...")
    pub(super) integrity: Option<String>,
    /// Registry-reported unpacked byte count, used only for fetch scheduling.
    pub(super) unpacked_size: Option<std::num::NonZeroU64>,
    /// Registry package-signature payload from `dist.signatures`.
    pub(super) registry_signatures: Vec<lpm_registry::RegistrySignature>,
    /// Registry publish timestamp for the selected version, used when
    /// checking signature key expiry.
    pub(super) registry_published_at: Option<String>,
    /// True when abbreviated packument `modified` already proved this package
    /// older than the active release-age cutoff during resolution.
    pub(super) registry_publish_time_old_by_modified: bool,
    /// Packument-level `modified` timestamp observed during resolution, used
    /// to reject stale cached release-time documents during hydration.
    pub(super) packument_modified: Option<String>,
    /// Platform restrictions declared by the selected package version.
    pub(super) platform: Option<lpm_resolver::PlatformMeta>,
    /// `engines.node` constraint declared by this package version.
    pub(super) node_engine: Option<String>,
    /// True when this package is reachable only through optional dependency
    /// edges.
    pub(super) optional: bool,
    /// Tarball URL from resolution — avoids re-fetching metadata during download.
    pub(super) tarball_url: Option<String>,
    /// Whether current metadata was already consulted for tarball lookup.
    /// Distinguishes a fresh-resolution `dist.tarball` miss from an older
    /// lockfile entry that simply has no cached tarball URL yet.
    pub(super) metadata_checked_for_tarball: bool,
    /// Resolution-time semantic digest for mutable directory/link sources.
    pub(super) manifest_fingerprint: Option<String>,
}

impl InstallPackage {
    pub(super) fn publish_time_evidence(&self) -> lpm_resolver::PublishTimeEvidence {
        if let Some(ts) = self.registry_published_at.as_deref()
            && lpm_resolver::parse_npm_time_unix(ts).is_some()
        {
            return lpm_resolver::PublishTimeEvidence::Timestamp(ts.to_owned());
        }
        if self.registry_publish_time_old_by_modified {
            return lpm_resolver::PublishTimeEvidence::OldEnoughByModified;
        }
        lpm_resolver::PublishTimeEvidence::MissingTimestamp
    }

    /// Parse the
    /// `source` string into a typed [`lpm_lockfile::Source`]. Used
    /// by the fetch-dispatch site to route non-Registry sources
    /// (`Source::Tarball` etc.) through their dedicated install
    /// path instead of the registry-routed fetch.
    ///
    /// Mirrors [`lpm_lockfile::LockedPackage::source_kind`] —
    /// returns `Some(Err(_))` for malformed source strings (the
    /// caller treats this as a programmer error since the
    /// lockfile's reader gate would have rejected such input).
    pub(super) fn source_kind(
        &self,
    ) -> Result<lpm_lockfile::Source, lpm_lockfile::SourceParseError> {
        lpm_lockfile::Source::parse(&self.source)
    }

    /// Source-aware existence check. `Source::Tarball` and `Source::Git`
    /// packages are looked up in the integrity-keyed CAS layout
    /// ([`PackageStore::has_tarball`]). A registry package is looked up by
    /// its `(name, version)` coordinate and counts only when the entry there
    /// holds the archive this package's integrity names
    /// ([`PackageStore::has_package_matching_integrity`]); without a recorded
    /// integrity it never counts, and the fetch verifies what it downloads.
    ///
    /// Trust-on-first-use `Source::Tarball` (integrity = None)
    /// returns `false` even when a coincidentally-named registry
    /// package exists in the store. The fetch must run to compute the
    /// integrity rather than silently substituting registry content.
    pub(super) fn store_has_source_aware(&self, store: &PackageStore, project_dir: &Path) -> bool {
        match self.source_kind() {
            Ok(lpm_lockfile::Source::Tarball { ref url }) if url.starts_with("file:") => {
                self.integrity.as_deref().is_some_and(|sri| {
                    sri_to_sha256_hex(sri).is_some_and(|hex| store.has_local_tarball(&hex))
                })
            }
            Ok(lpm_lockfile::Source::Tarball { .. }) => self
                .integrity
                .as_deref()
                .is_some_and(|sri| store.has_tarball(sri)),
            Ok(lpm_lockfile::Source::Git { .. }) => self
                .integrity
                .as_deref()
                .is_some_and(|sri| store.has_tarball(sri)),
            Ok(lpm_lockfile::Source::Directory { path }) => {
                // A `file:` folder is copied from where it lives, so "has it"
                // means the folder still holds a `package.json`; one moved or
                // deleted between resolve and link fails the install with a
                // clear error instead.
                let abs = project_dir.join(&path);
                abs.is_dir() && abs.join("package.json").is_file()
            }
            // Store v1 links a `link:` folder's files, so it needs the folder;
            // the virtual store links the folder itself, even before it
            // exists (see `store_has_for_install_layout`).
            Ok(lpm_lockfile::Source::Link { path }) => project_dir.join(&path).is_dir(),
            // A registry coordinate names no bytes: a different registry route
            // or a republished version can put another archive under it.
            Ok(lpm_lockfile::Source::Registry { .. }) => {
                self.integrity.as_deref().is_some_and(|sri| {
                    store.has_package_matching_integrity(&self.name, &self.version, sri)
                })
            }
            Err(_) => false,
        }
    }

    pub(super) fn store_has_for_install_layout(
        &self,
        store: &PackageStore,
        store_v2: Option<&lpm_store::v2::Store>,
        project_dir: &Path,
    ) -> bool {
        if let Some(v2_store) = store_v2 {
            match self.source_kind() {
                Ok(lpm_lockfile::Source::Link { .. }) => return true,
                Ok(lpm_lockfile::Source::Directory { .. }) => {
                    return self.store_has_source_aware(store, project_dir);
                }
                _ => {
                    return self.integrity.as_deref().is_some_and(|sri| {
                        let checked = v2_store.checked_pin(&self.name, &self.version, sri);
                        let lookup_sri = checked.as_deref().unwrap_or(sri);
                        v2_store.reusable_object(lookup_sri).is_ok_and(|obj| {
                            obj.is_some_and(|reusable| {
                                reusable.matches_requested_identity(&self.name, &self.version)
                            })
                        })
                    });
                }
            }
        }

        self.store_has_source_aware(store, project_dir)
    }

    /// Source-aware store path.
    ///
    /// Three CAS subtrees today, one path-resolution function:
    /// - `Source::Registry` → `package_dir(name, version)` (the
    ///   legacy `v1/{name}@{version}/` subtree).
    /// - `Source::Tarball { url: "https://..." }` → integrity-keyed
    ///   `v1/tarball/{algo}-{hex}/`.
    /// - `Source::Tarball { url: "file:..." }` → content-hash-keyed
    ///   `v1/tarball-local/sha256-{hex}/`. The hex
    ///   is derived from the SAME SRI; only the subtree differs.
    ///
    /// URL-scheme dispatch (vs a separate `Source` variant for
    /// local tarballs) is intentional: the wire format
    /// `tarball+<url-or-path>` covers both kinds, so the install
    /// pipeline reads the URL prefix at every routing site rather
    /// than carving a fifth `Source` variant. If routing-site count
    /// grows past a few call sites, revisit by introducing
    /// `Source::TarballLocal`.
    ///
    /// The optional `sri_override` lets post-fetch contexts pass
    /// the just-computed SRI before it's been written to
    /// `self.integrity`. Applies symmetrically to both tarball arms.
    ///
    /// Returns `None` for `Source::Tarball` with NO integrity
    /// available (neither override nor recorded). Callers must
    /// treat this as a programmer error — at every call site, an
    /// SRI should be available by construction (post-fetch from
    /// the download, post-resolve from the lockfile, or post-wake
    /// from the sibling task that just stored it). A `package_dir`
    /// fallback would silently substitute a registry-keyed path.
    ///
    /// Most callers should prefer [`Self::store_path_or_err`],
    /// which returns a typed error with full context instead of an
    /// `Option`. This `Option`-returning variant is kept for the
    /// offline-gate path where `None` is a *meaningful* signal
    /// ("not yet fetched") rather than a programmer error.
    pub(super) fn store_path_source_aware(
        &self,
        store: &PackageStore,
        project_dir: &Path,
        sri_override: Option<&str>,
    ) -> Option<PathBuf> {
        match self.source_kind() {
            Ok(lpm_lockfile::Source::Tarball { ref url }) if url.starts_with("file:") => {
                // Local-file tarball — content-keyed CAS subtree.
                // The SRI's raw hash bytes hex-encode to the CAS key.
                let sri = sri_override.or(self.integrity.as_deref())?;
                let hex = sri_to_sha256_hex(sri)?;
                store.tarball_local_store_path(&hex).ok()
            }
            Ok(lpm_lockfile::Source::Tarball { .. }) | Ok(lpm_lockfile::Source::Git { .. }) => {
                sri_override.or(self.integrity.as_deref()).and_then(|sri| {
                    store.tarball_store_path(sri).ok().or_else(|| {
                        lpm_common::Sri::parse(sri)
                            .ok()
                            .and_then(|parsed| parsed.single_canonical().map(|c| c.to_string()))
                            .and_then(|single| store.tarball_store_path(&single).ok())
                    })
                })
            }
            Ok(lpm_lockfile::Source::Directory { path })
            | Ok(lpm_lockfile::Source::Link { path }) => {
                // The "store path" of a local folder is the canonical folder
                // itself, which the linker copies or links (see
                // `link_materialization`).
                //
                // Canonicalize to make the path stable across symlink
                // chains in the source tree (e.g., a workspace symlink
                // pointing into a sibling project). A missing `file:`
                // folder returns None — same posture as the tarball arm
                // with no SRI: the typed-error variant `store_path_or_err`
                // surfaces a clear message, the `Option`-returning variant
                // signals "not yet available" to the offline gate. A
                // missing `link:` folder is linked where it will be.
                let abs = project_dir.join(&path);
                let canonical = if self.is_link_source() {
                    link_folder_path(&abs)
                } else {
                    abs.canonicalize().ok()?
                };
                // A `link:` folder outside the project is the usual case.
                if !self.is_link_source()
                    && let Ok(project_canonical) =
                        crate::workspace_discovery_cache::canonicalize_cached(project_dir)
                    && !canonical.starts_with(&project_canonical)
                    && !is_declared_workspace_package_source(
                        project_dir,
                        &canonical,
                        &self.name,
                        &self.version,
                    )
                {
                    tracing::warn!(
                        name = %self.name,
                        version = %self.version,
                        link_path = %path,
                        canonical = %canonical.display(),
                        project_root = %project_canonical.display(),
                        "link/directory dep resolves to a path outside the project tree \
                         (likely via a symlink) — confirm this is intentional",
                    );
                }
                Some(canonical)
            }
            _ => Some(store.package_dir(&self.name, &self.version)),
        }
    }

    /// typed-error variant of
    /// [`Self::store_path_source_aware`]. Returns a clear
    /// `LpmError::Internal` when a `Source::Tarball` package
    /// reaches a call site without an SRI in either the override
    /// or the recorded `integrity` field, and
    /// `LpmError::DependencySource` when a directory or link
    /// source's directory is missing or unreadable. Never fall back
    /// to a registry-keyed path for a tarball source.
    ///
    /// Use this at every site that knows it has an SRI by
    /// construction (post-fetch with computed_sri, post-store-hit
    /// where `store_has_source_aware()` already returned true,
    /// post-resolve with `p.integrity` populated from the
    /// lockfile). The only legitimate `None` case is the
    /// pre-fetch offline gate, where [`Self::store_path_source_aware`]
    /// is the right fit.
    pub(super) fn store_path_or_err(
        &self,
        store: &PackageStore,
        project_dir: &Path,
        sri_override: Option<&str>,
    ) -> Result<PathBuf, LpmError> {
        self.store_path_source_aware(store, project_dir, sri_override)
            .ok_or_else(|| match self.source_kind() {
                // A missing or unreadable directory is the dependency's own
                // source at fault, not LPM.
                Ok(lpm_lockfile::Source::Directory { path })
                | Ok(lpm_lockfile::Source::Link { path }) => LpmError::DependencySource(format!(
                    "directory/link source path {path:?} (resolved against {}) \
                         could not be canonicalized — missing or unreadable",
                    project_dir.display(),
                )),
                _ => LpmError::Internal(format!(
                    "install-source invariant: tarball-source package {}@{} reached \
                     a path-resolution site without an SRI (override + \
                     recorded integrity both absent). This is a programmer \
                     error in the install pipeline — please report.",
                    self.name, self.version,
                )),
            })
    }

    /// —
    /// wrapper identifier for the linker.
    ///
    /// Returns `Some` for every NON-Registry source — Directory,
    /// Link, and Tarball (remote + local). These all live in
    /// `node_modules/.lpm/<safe_name>+<wrapper_id>/` rather than
    /// the legacy `<safe_name>@<version>/` shape. The wrapper id
    /// is the source's [`lpm_lockfile::Source::source_id`]:
    ///
    /// - `Source::Directory` → `f-{16hex(rel-path)}`
    /// - `Source::Link` → `l-{16hex(rel-path)}`
    /// - `Source::Tarball` → `t-{16hex(url)}` (URL distinguishes
    ///   remote `https://…` from local `file:./…`)
    ///
    /// Returns `None` only for `Source::Registry` — the registry
    /// namespace doesn't share `(name, version)` keys with any other
    /// source kind, so the legacy `<name>@<version>` wrapper segment
    /// stays collision-free for registry deps.
    ///
    /// This must return a source-specific wrapper id for every
    /// non-registry source. Otherwise registry `foo@1.0.0` and
    /// tarball `foo@1.0.0` can collapse to the same wrapper segment
    /// `foo@1.0.0` and silently overwrite each other in
    /// `node_modules/.lpm/`. The invariant extends the helper
    /// to Tarball (which correlates with [`Self::materialization_for_source`]
    /// staying [`lpm_linker::Materialization::CasBacked`] for
    /// tarballs — the wrapper-segment fix is decoupled from the
    /// CAS-copy materialization).
    pub(super) fn wrapper_id_for_source(&self) -> Option<String> {
        match self.source_kind() {
            Ok(s @ lpm_lockfile::Source::Directory { .. })
            | Ok(s @ lpm_lockfile::Source::Link { .. })
            | Ok(s @ lpm_lockfile::Source::Tarball { .. }) => Some(s.source_id()),
            Ok(s @ lpm_lockfile::Source::Git { .. }) => Some(s.source_id()),
            _ => None,
        }
    }

    /// The canonical folder of the workspace member this package is, when
    /// it is a local folder among `linked_member_dirs` (see
    /// [`super::workspace::linked_member_dirs`]); `base_dir` is the
    /// directory its source path is relative to.
    pub(super) fn linked_member_dir(
        &self,
        base_dir: &Path,
        linked_member_dirs: &HashSet<PathBuf>,
    ) -> Option<PathBuf> {
        if linked_member_dirs.is_empty() {
            return None;
        }
        let path = self.local_folder_source_path()?;
        let dir = crate::workspace_discovery_cache::canonicalize_or_original(&base_dir.join(path));
        linked_member_dirs.contains(&dir).then_some(dir)
    }

    /// Whether this package is a `link:` folder, read without parsing the
    /// whole source.
    #[inline]
    pub(super) fn is_link_source(&self) -> bool {
        self.source.starts_with("link+")
    }

    /// The path of this package's local folder source (`file:` or `link:`),
    /// read without parsing the whole source.
    #[inline]
    pub(super) fn local_folder_source_path(&self) -> Option<&str> {
        self.source
            .strip_prefix("directory+")
            .or_else(|| self.source.strip_prefix("link+"))
            .filter(|path| !path.is_empty())
    }

    /// The materialization of this package for a linker over the virtual
    /// store when `virtual_store`: a `link:` folder and a workspace member
    /// reached from the graph (`linked_member`, see
    /// [`Self::linked_member_dir`]) are each a
    /// [`lpm_linker::Materialization::LinkedDirectory`] there, a live link
    /// to the folder, and everything else keeps
    /// [`Self::materialization_for_source`].
    pub(super) fn link_materialization(
        &self,
        linked_member: bool,
        virtual_store: bool,
    ) -> lpm_linker::Materialization {
        if virtual_store && (linked_member || self.is_link_source()) {
            lpm_linker::Materialization::LinkedDirectory
        } else {
            self.materialization_for_source()
        }
    }

    /// materialization
    /// strategy for the linker.
    ///
    /// Returns [`lpm_linker::Materialization::DirectorySource`] for
    /// `Source::Directory` (`file:` dir) and `Source::Link` (`link:`).
    /// The v1 isolated linker walks the source realpath and creates
    /// per-file absolute symlinks under the wrapper, so edits to the
    /// source's files are visible without re-running `lpm install`. The
    /// v2 and v3 store linkers link a store copy of a `file:` folder,
    /// refreshed from the folder's files whenever the install pipeline
    /// links it; a `link:` folder is linked itself there (see
    /// [`Self::link_materialization`]).
    ///
    /// Returns [`lpm_linker::Materialization::CasBacked`] (the
    /// default) for every CAS-backed source — Registry, Tarball
    /// (remote + local), and Git. The linker uses
    /// `link_dir_recursive` (clonefile / hardlink / copy) from
    /// `LinkTarget::store_path` (which lives inside the global CAS
    /// store).
    ///
    /// Decoupled from [`Self::wrapper_id_for_source`] so tarball
    /// LinkTargets get a distinct `+`-shape wrapper segment (no
    /// collision with the registry namespace) WITHOUT inheriting
    /// the directory-source per-file-symlink fanout.
    pub(super) fn materialization_for_source(&self) -> lpm_linker::Materialization {
        match self.source_kind() {
            Ok(lpm_lockfile::Source::Directory { .. }) | Ok(lpm_lockfile::Source::Link { .. }) => {
                lpm_linker::Materialization::DirectorySource
            }
            _ => lpm_linker::Materialization::CasBacked,
        }
    }
}

/// Where the `link:` folder at `path` is: its canonical path, or, for a
/// folder that doesn't exist (yet), the canonical path of its nearest
/// existing parent joined with the rest of `path`.
pub(super) fn link_folder_path(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        let Ok(mut canonical) = ancestor.canonicalize() else {
            continue;
        };
        // Pushed one component at a time: a Windows canonical path is a
        // verbatim one, which takes a `/` in a joined rest as part of a name.
        if let Ok(rest) = path.strip_prefix(ancestor) {
            for component in lpm_common::lexically_clean(rest).components() {
                match component {
                    std::path::Component::ParentDir => {
                        canonical.pop();
                    }
                    std::path::Component::Normal(segment) => canonical.push(segment),
                    std::path::Component::CurDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_) => {}
                }
            }
        }
        return canonical;
    }
    lpm_common::lexically_clean(path)
}
