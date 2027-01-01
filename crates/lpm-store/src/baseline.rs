use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lpm_common::LpmError;

use crate::{PackageStore, read_stored_integrity};

/// Resolved location of a package's source bytes along with the
/// integrity SRI recorded for that copy. Returned by
/// [`find_installed_package_baseline`].
#[derive(Debug, Clone)]
pub struct InstalledPackageBaseline {
    /// Absolute path to the package directory whose contents match the
    /// extracted tarball. Under v1 this is `<store>/v1/<safe>@<ver>/`;
    /// under a virtual store this is
    /// `<store>/v{2,3}/links/<graph-key>/node_modules/<name>/`
    /// (the link's independently materialized copy of the object-addressed
    /// bytes).
    pub package_dir: PathBuf,
    /// Absolute path to a directory holding the **pristine,
    /// never-mutated** copy of the published bytes for
    /// `(name, version)`.
    ///
    /// - Under v1, equals [`Self::package_dir`] — the v1 store dir is
    ///   pristine because patches mutate the project-private wrapper
    ///   at `<project>/.lpm/<seg>/node_modules/<name>/`, not the
    ///   store itself.
    /// - Under v2/v3, points at the store's immutable object projection. The
    ///   link entry at `package_dir` is the patch destination —
    ///   reading baselines from `package_dir` would re-feed
    ///   already-patched bytes to a second `apply_patch` and break
    ///   re-install idempotency.
    ///
    /// Read-only baseline consumers (patch engine pre-image reads,
    /// ADD/DELETE-hunk existence checks) MUST consult this field
    /// rather than `package_dir` to stay correct under both layouts.
    pub pristine_dir: PathBuf,
    /// SRI string of the source tarball — `meta.source_sri` under v2/v3,
    /// `<package_dir>/.integrity` under v1.
    pub integrity: String,
    /// Which store the lookup hit. Callers that need to read sentinel
    /// files (e.g. `<v1_dir>/.integrity`) only when on v1 can branch on
    /// this.
    pub layout: PackageBaselineLayout,
}

/// Discriminator for [`InstalledPackageBaseline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageBaselineLayout {
    /// Package found at `<store>/v1/<safe>@<ver>/`.
    V1,
    /// Package found in a v2 or v3 graph-keyed virtual-store link entry.
    V2,
    /// Package found in a flat npm-v3 `hoisted` `node_modules` directory
    /// tracked by `<project>/.lpm/hoisted-v2.json`.
    HoistedV2,
}

/// Invocation-local index over the v2 and v3 link entries, keyed by
/// `(name, version)`.
///
/// Built once per `lpm rebuild` / `lpm approve-scripts` /
/// `all_scripted_packages_trusted` / `scriptable_package_rows` from a
/// single ordered walk of [`crate::v2::Store::iter_link_entries`].
/// Subsequent per-package lookups become O(1) hashmap reads instead
/// of re-scanning every link entry + parsing every sidecar JSON.
///
/// **Why this matters.** [`find_installed_package_baseline`] is O(N) with
/// a sidecar parse per call. The rebuild pipeline calls it inside per-package
/// loops over the lockfile — on a 1000-package lockfile against a 5000-link
/// global store that's 5M sidecar reads per invocation, pure waste since the
/// link-entry layout doesn't change mid-command.
///
/// **First-match semantics preserved.** When the same
/// `(name, version)` appears under multiple graph keys (multi-source-
/// same-coords or peer-divergent installs sharing coords), the first
/// entry seen in `iter_link_entries()` directory order wins —
/// matching the legacy linear scan's tie-breaking.
///
/// Construction is best-effort: malformed sidecars are silently
/// skipped. An empty index is cheap and safe — callers on stores
/// with no virtual-store entries get an empty map and pay only the v1 fallback.
#[derive(Debug, Clone, Default)]
pub struct V2BaselineIndex {
    by_coords: HashMap<(String, String), Arc<InstalledPackageBaseline>>,
    by_integrity: HashMap<String, Arc<InstalledPackageBaseline>>,
    ambiguous_integrities: HashSet<String>,
    by_graph_digest: HashMap<String, Arc<InstalledPackageBaseline>>,
    graph_dependencies: HashMap<String, Vec<crate::v2::link_meta::LinkMetaDep>>,
    graph_digest_by_package_dir: HashMap<PathBuf, (String, Arc<InstalledPackageBaseline>)>,
    /// Multi-location baselines for flat-hoisted installs keyed by instance ID.
    by_instance: HashMap<lpm_common::PackageInstanceId, Vec<Arc<InstalledPackageBaseline>>>,
    /// Exact directory lookup for flat-hoisted packages (without polluting
    /// `by_graph_digest` with synthetic virtual-store digests).
    hoisted_by_package_dir: HashMap<PathBuf, Arc<InstalledPackageBaseline>>,
    is_flat_hoisted: bool,
}

static PROJECT_INDEX_BUILDS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static THREAD_PROJECT_INDEX_BUILDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Keeps the store's links tier, whose packages a baseline reads and a
/// rebuild runs, and the objects tier they come from to their owner before
/// anything there is read: an earlier release may have left them open to
/// other accounts.
fn keep_tiers_private(store: &crate::v2::Store) -> std::io::Result<()> {
    for tier in [store.paths().links_root(), store.paths().objects_root()] {
        crate::v2::fs_util::harden_store_tier_once(&tier).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("failed to keep {} private: {error}", tier.display()),
            )
        })?;
    }
    Ok(())
}

impl V2BaselineIndex {
    /// The package directories of the link entries this index holds.
    pub fn package_dirs(&self) -> impl Iterator<Item = &Path> {
        self.graph_digest_by_package_dir
            .keys()
            .map(PathBuf::as_path)
    }

    /// Project indexes this process has built with [`Self::for_project`].
    pub fn project_index_builds() -> u64 {
        PROJECT_INDEX_BUILDS.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn thread_project_index_builds() -> u64 {
        THREAD_PROJECT_INDEX_BUILDS.with(std::cell::Cell::get)
    }

    /// Build a coordinate-keyed index directly from already-materialized v2/v3
    /// package directories without walking `node_modules` or re-reading link
    /// sidecars on disk. Callers must pass direct roots before transitives,
    /// supply the store object `pristine_dir` and integrity when known, and
    /// fall back to [`Self::for_project`] when patches are active or multiple
    /// distinct materialized instances share `(name, version)`.
    pub fn from_materialized_coords(
        entries: impl IntoIterator<Item = (String, String, PathBuf, PathBuf, String)>,
    ) -> Self {
        let mut index = Self::default();
        for (name, version, package_dir, pristine_dir, integrity) in entries {
            let baseline = Arc::new(InstalledPackageBaseline {
                package_dir,
                pristine_dir,
                integrity: integrity.clone(),
                layout: PackageBaselineLayout::V2,
            });
            index
                .by_coords
                .entry((name, version))
                .or_insert_with(|| Arc::clone(&baseline));
            if !integrity.is_empty() {
                if let Some(existing) = index.by_integrity.get(&integrity) {
                    if existing.package_dir != baseline.package_dir {
                        index.ambiguous_integrities.insert(integrity);
                    }
                } else {
                    index.by_integrity.insert(integrity, baseline);
                }
            }
        }
        index
    }

    /// Build a project-scoped index by walking only the link entries
    /// the project's `<project>/node_modules/` tree actually points
    /// at, BFS'd through each entry's `LinkMeta.deps` to cover
    /// transitives.
    ///
    /// **Why this exists.** [`Self::build`] (the global walker) keys
    /// on `(name, version)` and keeps the first match in directory
    /// iteration order. Once patched and unpatched installs of the
    /// same coords can legitimately coexist on disk (the patch
    /// fingerprint splits them into distinct link entries),
    /// "first global match" is no longer safe — the rebuild pipeline
    /// could read scripts / trust / build-marker state from the wrong
    /// link entry, and write its build marker into a sibling
    /// project's store dir.
    ///
    /// **The walk.** Every entry under `<project>/node_modules/`
    /// that resolves to a v2 or v3 `links/<key>/...` entry is a
    /// seed. From each seed link entry's [`LinkMeta::deps`], the
    /// dep's link-entry directory name is reconstructed
    /// (`{safe_name}@{version}+{short_hex}`, with legacy 16-hex fallback)
    /// and visited too. Repeated until a fixed point is reached.
    ///
    /// **Safety.** Any sidecar that fails to parse, any symlink that
    /// points outside both virtual stores, any non-symlink entry, and any
    /// reachable link entry whose `node_modules/<pkg>/` is missing
    /// is silently skipped. Each skip is logged at `tracing::debug!`
    /// so a malformed install surfaces under `RUST_LOG=debug`
    /// without blocking the operation.
    ///
    /// **Fallback contract.** When the project has no `node_modules/`
    /// (fresh checkout, never installed), or every symlink resolves
    /// outside both virtual stores (pure-v1 install), this returns an empty
    /// index. Callers route through
    /// [`find_installed_package_baseline_indexed`] which falls
    /// through to the v1 lookup on miss — same behavior as a
    /// freshly-built [`Self::build`] empty index.
    pub fn for_project(project_dir: &Path, lpm_root: &lpm_common::LpmRoot) -> Self {
        PROJECT_INDEX_BUILDS.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        THREAD_PROJECT_INDEX_BUILDS.with(|c| c.set(c.get() + 1));
        let mut merged = Self::default();
        let mut merge_partial = |partial: Self| {
            for (key, baseline) in partial.by_coords {
                merged.by_coords.entry(key).or_insert(baseline);
            }
            for (key, baseline) in partial.by_integrity {
                if let Some(existing) = merged.by_integrity.get(&key) {
                    if existing.package_dir != baseline.package_dir {
                        merged.ambiguous_integrities.insert(key);
                    }
                } else {
                    merged.by_integrity.insert(key, baseline);
                }
            }
            merged
                .ambiguous_integrities
                .extend(partial.ambiguous_integrities);
            for (key, baseline) in partial.by_graph_digest {
                merged.by_graph_digest.entry(key).or_insert(baseline);
            }
            for (key, dependencies) in partial.graph_dependencies {
                merged.graph_dependencies.entry(key).or_insert(dependencies);
            }
            for (key, graph_digest) in partial.graph_digest_by_package_dir {
                merged
                    .graph_digest_by_package_dir
                    .entry(key)
                    .or_insert(graph_digest);
            }
            for (inst_id, baselines) in partial.by_instance {
                merged
                    .by_instance
                    .entry(inst_id)
                    .or_default()
                    .extend(baselines);
            }
            for (dir, baseline) in partial.hoisted_by_package_dir {
                merged.hoisted_by_package_dir.entry(dir).or_insert(baseline);
            }
            merged.is_flat_hoisted |= partial.is_flat_hoisted;
        };

        let hoisted_v2_path = project_dir.join(".lpm").join("hoisted-v2.json");
        if hoisted_v2_path.is_file() {
            let partial = Self::for_project_hoisted_v2(project_dir, &hoisted_v2_path, lpm_root);
            let populated = partial.is_flat_hoisted;
            merge_partial(partial);
            if populated {
                return merged;
            }
        }

        let local_links_root = project_dir.join("node_modules").join(".lpm");
        let manifest_path = local_links_root.join(".manifest.json");
        if manifest_path.is_file() {
            let resolved_links_root =
                read_manifest_virtual_store_root(&local_links_root, &manifest_path)
                    .unwrap_or_else(|| local_links_root.clone());
            let active_version = crate::StoreVersion::from_env();
            let store_versions: [crate::StoreVersion; 2] = match active_version {
                crate::StoreVersion::V3 => [crate::StoreVersion::V3, crate::StoreVersion::V2],
                _ => [crate::StoreVersion::V2, crate::StoreVersion::V3],
            };
            for version in store_versions {
                let store = crate::v2::Store::from_lpm_root_for_version(lpm_root, version);
                let partial =
                    Self::for_project_links_root(project_dir, &resolved_links_root, &store, false);
                let populated = !partial.by_graph_digest.is_empty();
                merge_partial(partial);
                if populated {
                    return merged;
                }
            }
        }

        for version in [crate::StoreVersion::V2, crate::StoreVersion::V3] {
            let store = crate::v2::Store::from_lpm_root_for_version(lpm_root, version);
            let links_root = store.paths().links_root();
            merge_partial(Self::for_project_links_root(
                project_dir,
                &links_root,
                &store,
                true,
            ));
        }
        merged
    }

    fn for_project_hoisted_v2(
        project_dir: &Path,
        hoisted_manifest_path: &Path,
        lpm_root: &lpm_common::LpmRoot,
    ) -> Self {
        #[derive(serde::Deserialize)]
        struct HoistedV2ManifestView {
            schema_version: u32,
            entries: Vec<HoistedV2EntryView>,
        }
        #[derive(serde::Deserialize)]
        struct HoistedV2EntryView {
            rel_path: String,
            name: String,
            version: String,
            source_sri: String,
            kind: String,
            #[serde(default)]
            instance_id: Option<String>,
        }

        let Ok(raw) =
            lpm_common::read_text_file_capped_nofollow(hoisted_manifest_path, 32 * 1024 * 1024)
        else {
            return Self::default();
        };
        let Ok(manifest) = serde_json::from_str::<HoistedV2ManifestView>(&raw) else {
            return Self::default();
        };
        if manifest.schema_version != 1 {
            return Self::default();
        }
        // Fail closed: reject the entire manifest if any entry has an unsafe path.
        if manifest
            .entries
            .iter()
            .any(|entry| !lpm_common::is_valid_hoisted_rel_path(&entry.rel_path))
        {
            return Self::default();
        }

        let active_version = crate::StoreVersion::from_env();
        let store_versions: [crate::StoreVersion; 2] = match active_version {
            crate::StoreVersion::V3 => [crate::StoreVersion::V3, crate::StoreVersion::V2],
            _ => [crate::StoreVersion::V2, crate::StoreVersion::V3],
        };
        let stores: [crate::v2::Store; 2] = [
            crate::v2::Store::from_lpm_root_for_version(lpm_root, store_versions[0]),
            crate::v2::Store::from_lpm_root_for_version(lpm_root, store_versions[1]),
        ];

        let mut by_coords: HashMap<(String, String), Arc<InstalledPackageBaseline>> =
            HashMap::new();
        let mut by_integrity: HashMap<String, Arc<InstalledPackageBaseline>> = HashMap::new();
        let mut ambiguous_integrities = HashSet::new();
        let mut by_instance: HashMap<
            lpm_common::PackageInstanceId,
            Vec<Arc<InstalledPackageBaseline>>,
        > = HashMap::new();
        let mut hoisted_by_package_dir: HashMap<PathBuf, Arc<InstalledPackageBaseline>> =
            HashMap::new();

        let nm_root = project_dir.join("node_modules");
        for entry in manifest.entries {
            if entry.kind != "cas" || entry.source_sri.is_empty() {
                continue;
            }
            let mut package_dir = nm_root.clone();
            for seg in entry.rel_path.split('/') {
                package_dir.push(seg);
            }
            if !package_dir
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
            {
                continue;
            }
            let Some(pristine_dir) = stores.iter().find_map(|store| {
                let dir = store
                    .resolved_object_dir(&entry.source_sri)
                    .ok()
                    .or_else(|| store.paths().object_dir(&entry.source_sri).ok())?;
                dir.is_dir().then_some(dir)
            }) else {
                continue;
            };

            let baseline = Arc::new(InstalledPackageBaseline {
                package_dir: package_dir.clone(),
                pristine_dir,
                layout: PackageBaselineLayout::HoistedV2,
                integrity: entry.source_sri.clone(),
            });
            if let Some(existing) = by_integrity.get(&entry.source_sri) {
                if existing.package_dir != baseline.package_dir {
                    ambiguous_integrities.insert(entry.source_sri.clone());
                }
            } else {
                by_integrity.insert(entry.source_sri.clone(), Arc::clone(&baseline));
            }
            if let Ok(canon) = package_dir.canonicalize() {
                if canon != package_dir {
                    hoisted_by_package_dir.insert(package_dir.clone(), Arc::clone(&baseline));
                }
                hoisted_by_package_dir.insert(canon, Arc::clone(&baseline));
            } else {
                hoisted_by_package_dir.insert(package_dir, Arc::clone(&baseline));
            }
            if let Some(inst_id) = entry
                .instance_id
                .as_deref()
                .and_then(|s| lpm_common::PackageInstanceId::parse(s).ok())
            {
                by_instance
                    .entry(inst_id)
                    .or_default()
                    .push(Arc::clone(&baseline));
            }
            by_coords
                .entry((entry.name, entry.version))
                .or_insert(baseline);
        }

        for list in by_instance.values_mut() {
            list.sort_by(|a, b| a.package_dir.cmp(&b.package_dir));
        }

        Self {
            by_coords,
            by_integrity,
            ambiguous_integrities,
            by_graph_digest: HashMap::new(),
            graph_dependencies: HashMap::new(),
            graph_digest_by_package_dir: HashMap::new(),
            by_instance,
            hoisted_by_package_dir,
            is_flat_hoisted: true,
        }
    }

    fn for_project_links_root(
        project_dir: &Path,
        links_root: &Path,
        store_v2: &crate::v2::Store,
        check_store_privacy: bool,
    ) -> Self {
        use {HashSet, VecDeque};

        if check_store_privacy && let Err(error) = keep_tiers_private(store_v2) {
            tracing::warn!(
                "not reading installed packages from {}: {error}",
                links_root.display()
            );
            return Self::default();
        }
        let mut by_coords: HashMap<(String, String), Arc<InstalledPackageBaseline>> =
            HashMap::new();
        let mut by_integrity: HashMap<String, Arc<InstalledPackageBaseline>> = HashMap::new();
        let mut ambiguous_integrities = HashSet::new();
        let mut by_graph_digest = HashMap::new();
        let mut graph_dependencies = HashMap::new();
        let mut graph_digest_by_package_dir = HashMap::new();

        // Seeds: every direct symlink under `<project>/node_modules/`
        // whose target lives inside `<links_root>/<key>/`. Direct-bin
        // compatibility roots point at project-local copies instead;
        // those copies use the same `<key>` directory name, so they
        // map back to the owning link entry before the sidecar walk.
        let canonical_links_root = links_root.canonicalize().ok();
        let mut to_visit: VecDeque<PathBuf> = VecDeque::new();
        let mut visited: HashSet<PathBuf> = HashSet::new();
        let nm_root = project_dir.join("node_modules");
        let compatibility_root = nm_root.join(".lpm").join("compat");
        let canonical_compatibility_root = compatibility_root.canonicalize().ok();
        if let Ok(read_dir) = std::fs::read_dir(&nm_root) {
            for entry in read_dir.flatten() {
                let symlink_path = entry.path();
                seed_project_link_dir(
                    &symlink_path,
                    links_root,
                    canonical_links_root.as_deref(),
                    &compatibility_root,
                    canonical_compatibility_root.as_deref(),
                    &mut visited,
                    &mut to_visit,
                );

                // Scoped direct deps live at `node_modules/@scope/pkg`,
                // so the project root contains a REAL `@scope/` dir and
                // the symlink is one level deeper. Without this extra
                // walk, `for_project` misses every scoped direct dep.
                let file_type = match entry.file_type() {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                let is_scope_dir = file_type.is_dir()
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with('@'));
                if !is_scope_dir {
                    continue;
                }

                if let Ok(scope_entries) = std::fs::read_dir(&symlink_path) {
                    for scope_entry in scope_entries.flatten() {
                        seed_project_link_dir(
                            &scope_entry.path(),
                            links_root,
                            canonical_links_root.as_deref(),
                            &compatibility_root,
                            canonical_compatibility_root.as_deref(),
                            &mut visited,
                            &mut to_visit,
                        );
                    }
                }
            }
        }

        // BFS through each link entry's `LinkMeta.deps`. Sibling entries are
        // reached by reconstructing their directory name from the dep's
        // `target_graph_key` digest + name + version. Each dep carries its
        // expected full digest and fallback suffix candidate so a colliding
        // 8-hex entry never masks the intended dependency and shared deps do
        // not repeat directory stats or sidecar reads.
        struct ExpectedBaselineDep {
            digest_hex: String,
            fallback_dir: Option<PathBuf>,
        }
        let mut to_visit_entries: VecDeque<(PathBuf, Option<ExpectedBaselineDep>)> =
            to_visit.into_iter().map(|dir| (dir, None)).collect();
        let mut queued_digests: HashSet<String> = HashSet::new();
        while let Some((primary_dir, expected_dep)) = to_visit_entries.pop_front() {
            let (link_dir, meta) = match expected_dep {
                None => match crate::v2::link_meta::LinkMeta::read_from(&primary_dir) {
                    Ok(m) => (primary_dir, m),
                    Err(e) => {
                        tracing::debug!(
                            "v2 project-scoped index: skipping {}: sidecar unreadable ({e})",
                            primary_dir.display()
                        );
                        continue;
                    }
                },
                Some(ExpectedBaselineDep {
                    digest_hex: expected_digest,
                    fallback_dir,
                }) => match crate::v2::link_meta::LinkMeta::read_from(&primary_dir) {
                    Ok(m) if m.graph_key_digest_hex == expected_digest => {
                        if !visited.insert(primary_dir.clone()) {
                            continue;
                        }
                        (primary_dir, m)
                    }
                    _ => {
                        let Some(alt_dir) = fallback_dir else {
                            continue;
                        };
                        match crate::v2::link_meta::LinkMeta::read_from(&alt_dir) {
                            Ok(m) if m.graph_key_digest_hex == expected_digest => {
                                if !visited.insert(alt_dir.clone()) {
                                    continue;
                                }
                                (alt_dir, m)
                            }
                            _ => continue,
                        }
                    }
                },
            };
            // Destructure meta to move name/version/source_sri
            // directly into the HashMap key + baseline without cloning.
            let crate::v2::link_meta::LinkMeta {
                name: meta_name,
                version: meta_version,
                source_sri: meta_sri,
                graph_key_digest_hex: graph_digest,
                deps: meta_deps,
                ..
            } = meta;
            queued_digests.insert(graph_digest.clone());

            let package_dir = link_dir.join("node_modules").join(&meta_name);
            if !is_real_directory(&package_dir) {
                tracing::debug!(
                    "v2 project-scoped index: skipping {}: package dir missing",
                    link_dir.display()
                );
                continue;
            }
            let Ok(pristine_dir) = store_v2.paths().resolved_object_dir(&meta_sri) else {
                continue;
            };
            if !is_real_directory(&pristine_dir) {
                continue;
            }
            // Project-scoped: in a single project a (name, version) is
            // resolved by exactly one link entry, except the
            // multi-source-same-coords corner case (two distinct
            // sources sharing coords and BOTH symlinked from the
            // project — rare). Keep first-write-wins: the seed-symlink
            // walk inserts before the BFS, and BFS itself is FIFO, so
            // the chosen entry is whichever is closer to the project
            // root in the symlink graph.
            let baseline = Arc::new(InstalledPackageBaseline {
                package_dir,
                pristine_dir,
                integrity: meta_sri.clone(),
                layout: PackageBaselineLayout::V2,
            });
            if let Some(existing) = by_integrity.get(&meta_sri) {
                if existing.package_dir != baseline.package_dir {
                    ambiguous_integrities.insert(meta_sri.clone());
                }
            } else {
                by_integrity.insert(meta_sri, Arc::clone(&baseline));
            }
            let canonical_pkg_dir = canonicalize_under_links_root(
                &baseline.package_dir,
                links_root,
                canonical_links_root.as_deref(),
            );
            if canonical_pkg_dir != baseline.package_dir {
                graph_digest_by_package_dir.insert(
                    baseline.package_dir.clone(),
                    (graph_digest.clone(), Arc::clone(&baseline)),
                );
            }
            graph_digest_by_package_dir.insert(
                canonical_pkg_dir,
                (graph_digest.clone(), Arc::clone(&baseline)),
            );
            by_graph_digest
                .entry(graph_digest.clone())
                .or_insert_with(|| Arc::clone(&baseline));
            graph_dependencies
                .entry(graph_digest)
                .or_insert_with(|| meta_deps.clone());
            by_coords
                .entry((meta_name, meta_version))
                .or_insert(baseline);
            let parent_uses_legacy_hex = link_dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.rsplit_once('+'))
                .is_some_and(|(_, suffix)| {
                    suffix.len() == crate::v2::GraphKey::LEGACY_SHORT_HEX_LEN
                });
            for dep in &meta_deps {
                if dep.target_graph_key.len() < crate::v2::GraphKey::LEGACY_SHORT_HEX_LEN
                    || !queued_digests.insert(dep.target_graph_key.clone())
                {
                    continue;
                }
                let primary_name = if parent_uses_legacy_hex {
                    crate::v2::GraphKey::canonical_legacy_dir_name_from_hex(
                        &dep.target_name,
                        &dep.target_version,
                        &dep.target_graph_key,
                    )
                } else {
                    crate::v2::GraphKey::canonical_dir_name_from_hex(
                        &dep.target_name,
                        &dep.target_version,
                        &dep.target_graph_key,
                    )
                };
                let fallback_name = if parent_uses_legacy_hex {
                    crate::v2::GraphKey::canonical_dir_name_from_hex(
                        &dep.target_name,
                        &dep.target_version,
                        &dep.target_graph_key,
                    )
                } else {
                    crate::v2::GraphKey::canonical_legacy_dir_name_from_hex(
                        &dep.target_name,
                        &dep.target_version,
                        &dep.target_graph_key,
                    )
                };
                let Some(primary_name) = primary_name else {
                    continue;
                };
                let primary_path = links_root.join(&primary_name);
                let fallback_path = fallback_name.map(|name| links_root.join(name));
                to_visit_entries.push_back((
                    primary_path,
                    Some(ExpectedBaselineDep {
                        digest_hex: dep.target_graph_key.clone(),
                        fallback_dir: fallback_path,
                    }),
                ));
            }
        }

        Self {
            by_coords,
            by_integrity,
            ambiguous_integrities,
            by_graph_digest,
            graph_dependencies,
            graph_digest_by_package_dir,
            by_instance: HashMap::new(),
            hoisted_by_package_dir: HashMap::new(),
            is_flat_hoisted: false,
        }
    }

    /// Walk every virtual-store link entry under `lpm_root` once and produce an
    /// invocation-local lookup index.
    ///
    /// Returns `Ok(empty)` when both virtual stores are empty or absent — callers should
    /// always succeed-then-fall-back via [`Self::lookup`], not gate on
    /// emptiness.
    ///
    /// **Use [`Self::for_project`] when the caller has a project
    /// directory in scope.** The global walk's first-match-wins
    /// tie-breaking is incorrect under multi-link-per-coords
    /// states. `for_project` is the supported lookup path for
    /// `lpm rebuild` / `lpm approve-scripts` and any other read of
    /// project-side script state.
    pub fn build(lpm_root: &lpm_common::LpmRoot) -> Result<Self, LpmError> {
        let mut by_coords: HashMap<(String, String), Arc<InstalledPackageBaseline>> =
            HashMap::new();
        let mut by_integrity: HashMap<String, Arc<InstalledPackageBaseline>> = HashMap::new();
        let mut ambiguous_integrities = HashSet::new();
        let mut by_graph_digest = HashMap::new();
        let mut graph_dependencies = HashMap::new();
        let mut graph_digest_by_package_dir = HashMap::new();
        for version in [crate::StoreVersion::V2, crate::StoreVersion::V3] {
            let store_v2 = crate::v2::Store::from_lpm_root_for_version(lpm_root, version);
            keep_tiers_private(&store_v2).map_err(|error| LpmError::Store(error.to_string()))?;
            let links_root = store_v2.paths().links_root();
            let canonical_links_root = links_root.canonicalize().ok();
            for (link_dir, meta) in store_v2.iter_link_entries()? {
                let key = (meta.name.clone(), meta.version.clone());
                let package_dir = link_dir.join("node_modules").join(&meta.name);
                if !is_real_directory(&package_dir) {
                    continue;
                }
                let Ok(pristine_dir) = store_v2.paths().resolved_object_dir(&meta.source_sri)
                else {
                    continue;
                };
                if !is_real_directory(&pristine_dir) {
                    continue;
                }
                let baseline = Arc::new(InstalledPackageBaseline {
                    package_dir,
                    pristine_dir,
                    integrity: meta.source_sri.clone(),
                    layout: PackageBaselineLayout::V2,
                });
                if let Some(existing) = by_integrity.get(&meta.source_sri) {
                    if existing.package_dir != baseline.package_dir {
                        ambiguous_integrities.insert(meta.source_sri.clone());
                    }
                } else {
                    by_integrity.insert(meta.source_sri.clone(), Arc::clone(&baseline));
                }
                let canonical_pkg_dir = canonicalize_under_links_root(
                    &baseline.package_dir,
                    &links_root,
                    canonical_links_root.as_deref(),
                );
                if canonical_pkg_dir != baseline.package_dir {
                    graph_digest_by_package_dir.insert(
                        baseline.package_dir.clone(),
                        (meta.graph_key_digest_hex.clone(), Arc::clone(&baseline)),
                    );
                }
                graph_digest_by_package_dir.insert(
                    canonical_pkg_dir,
                    (meta.graph_key_digest_hex.clone(), Arc::clone(&baseline)),
                );
                by_graph_digest
                    .entry(meta.graph_key_digest_hex.clone())
                    .or_insert_with(|| Arc::clone(&baseline));
                graph_dependencies
                    .entry(meta.graph_key_digest_hex)
                    .or_insert(meta.deps);
                by_coords.entry(key).or_insert(baseline);
            }
        }
        Ok(Self {
            by_coords,
            by_integrity,
            ambiguous_integrities,
            by_graph_digest,
            graph_dependencies,
            graph_digest_by_package_dir,
            by_instance: HashMap::new(),
            hoisted_by_package_dir: HashMap::new(),
            is_flat_hoisted: false,
        })
    }

    /// Enumerate indexed virtual-store materializations, including shared integrities.
    pub fn materializations(&self) -> impl Iterator<Item = &InstalledPackageBaseline> {
        self.by_graph_digest.values().map(Arc::as_ref)
    }

    /// Every package directory a [`Self::for_project`] index reached, once
    /// each. Unlike [`Self::materializations`], which keeps one entry per
    /// graph digest, it lists both a v2 and a v3 entry that share one.
    pub fn materialized_package_dirs(&self) -> impl Iterator<Item = &Path> {
        let mut seen = HashSet::with_capacity(self.graph_digest_by_package_dir.len());
        self.graph_digest_by_package_dir
            .values()
            .map(|(_, baseline)| baseline.package_dir.as_path())
            .filter(move |package_dir| seen.insert(*package_dir))
    }

    /// O(1) lookup. `None` means no v2 link entry covers the
    /// `(name, version)` pair — caller should fall back to v1.
    pub fn lookup(&self, name: &str, version: &str) -> Option<&InstalledPackageBaseline> {
        self.by_coords
            .get(&(name.to_string(), version.to_string()))
            .map(Arc::as_ref)
    }

    /// O(1) lookup by the package tarball's SRI identity.
    ///
    /// Unlike [`Self::lookup`], this remains unambiguous when different
    /// registries provide different bytes for the same package coordinates.
    pub fn lookup_by_integrity(&self, integrity: &str) -> Option<&InstalledPackageBaseline> {
        (!self.ambiguous_integrities.contains(integrity))
            .then(|| self.by_integrity.get(integrity).map(Arc::as_ref))
            .flatten()
    }

    /// Resolve the exact virtual-store materialization identified by a graph digest.
    pub fn lookup_by_graph_digest(&self, graph_digest: &str) -> Option<&InstalledPackageBaseline> {
        self.by_graph_digest.get(graph_digest).map(Arc::as_ref)
    }

    /// Resolve a graph digest while sharing the indexed baseline allocation.
    pub fn lookup_shared_by_graph_digest(
        &self,
        graph_digest: &str,
    ) -> Option<&Arc<InstalledPackageBaseline>> {
        self.by_graph_digest.get(graph_digest)
    }

    /// Resolve an unambiguous integrity while sharing the indexed baseline allocation.
    pub fn lookup_shared_by_integrity(
        &self,
        integrity: &str,
    ) -> Option<&Arc<InstalledPackageBaseline>> {
        (!self.ambiguous_integrities.contains(integrity))
            .then(|| self.by_integrity.get(integrity))
            .flatten()
    }

    /// Return the exact dependency graph edges recorded for a link entry.
    pub fn graph_dependencies(
        &self,
        graph_digest: &str,
    ) -> Option<&[crate::v2::link_meta::LinkMetaDep]> {
        self.graph_dependencies.get(graph_digest).map(Vec::as_slice)
    }

    /// Match a project-side symlink target to its exact link-entry digest.
    pub fn graph_digest_for_package_dir(&self, package_dir: &Path) -> Option<&str> {
        if let Some((digest, _)) = self.graph_digest_by_package_dir.get(package_dir) {
            return Some(digest.as_str());
        }
        let canonical = package_dir.canonicalize().ok()?;
        self.graph_digest_by_package_dir
            .get(&canonical)
            .map(|(digest, _)| digest.as_str())
    }

    /// Resolve a materialized directory without conflating graph digests across store versions.
    pub fn lookup_by_package_dir(&self, package_dir: &Path) -> Option<&InstalledPackageBaseline> {
        if let Some((_, baseline)) = self.graph_digest_by_package_dir.get(package_dir) {
            return Some(baseline.as_ref());
        }
        if let Some(baseline) = self.hoisted_by_package_dir.get(package_dir) {
            return Some(baseline.as_ref());
        }
        let canonical = package_dir.canonicalize().ok()?;
        if let Some((_, baseline)) = self.graph_digest_by_package_dir.get(&canonical) {
            return Some(baseline.as_ref());
        }
        self.hoisted_by_package_dir.get(&canonical).map(Arc::as_ref)
    }

    /// Whether this project index was populated from a flat npm-v3
    /// `.lpm/hoisted-v2.json` manifest.
    pub fn is_flat_hoisted(&self) -> bool {
        self.is_flat_hoisted
    }

    /// Return all materialized physical copies for `instance_id` in a flat
    /// hoisted project (root and nested locations).
    pub fn lookup_all_by_instance(
        &self,
        instance_id: lpm_common::PackageInstanceId,
    ) -> Option<&[Arc<InstalledPackageBaseline>]> {
        self.by_instance.get(&instance_id).map(Vec::as_slice)
    }

    /// Return the full instance-to-locations map for a flat hoisted project.
    pub fn all_flat_instance_baselines(
        &self,
    ) -> &HashMap<lpm_common::PackageInstanceId, Vec<Arc<InstalledPackageBaseline>>> {
        &self.by_instance
    }
}

fn canonicalize_under_links_root(
    package_dir: &Path,
    links_root: &Path,
    canonical_links_root: Option<&Path>,
) -> PathBuf {
    if let Some(canonical_root) = canonical_links_root {
        if package_dir.starts_with(canonical_root) {
            return package_dir.to_path_buf();
        }
        if let Ok(rel) = package_dir.strip_prefix(links_root) {
            let mut canonical = PathBuf::with_capacity(
                canonical_root.as_os_str().len() + rel.as_os_str().len() + 1,
            );
            canonical.push(canonical_root);
            canonical.push(rel);
            return canonical;
        }
    }
    package_dir
        .canonicalize()
        .unwrap_or_else(|_| package_dir.to_path_buf())
}

fn seed_project_link_dir(
    symlink_path: &Path,
    links_root: &Path,
    canonical_links_root: Option<&Path>,
    compatibility_root: &Path,
    canonical_compatibility_root: Option<&Path>,
    visited: &mut HashSet<PathBuf>,
    to_visit: &mut VecDeque<PathBuf>,
) {
    // `read_link` reads the symlink target without following further
    // symlinks. v2 plants ABSOLUTE symlinks at the project root today,
    // but nested scoped entries should still resolve relative to their
    // own parent dir if that ever changes.
    let target = match std::fs::read_link(symlink_path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let target = if target.is_absolute() {
        target
    } else {
        normalize_lexical_path(
            &symlink_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(target),
        )
    };
    let link_dir = link_dir_under_root(&target, links_root)
        .or_else(|| canonical_links_root.and_then(|root| link_dir_under_root(&target, root)))
        .or_else(|| link_dir_from_compatibility_root(&target, compatibility_root, links_root))
        .or_else(|| {
            canonical_compatibility_root
                .and_then(|root| link_dir_from_compatibility_root(&target, root, links_root))
        })
        .or_else(|| {
            let canonical_target = target.canonicalize().ok()?;
            canonical_links_root
                .and_then(|root| link_dir_under_root(&canonical_target, root))
                .or_else(|| {
                    canonical_compatibility_root.and_then(|root| {
                        link_dir_from_compatibility_root(&canonical_target, root, links_root)
                    })
                })
        });
    if let Some(link_dir) = link_dir
        && visited.insert(link_dir.clone())
    {
        to_visit.push_back(link_dir);
    }
}

fn read_manifest_virtual_store_root(
    local_links_root: &Path,
    manifest_path: &Path,
) -> Option<PathBuf> {
    let local_nm = local_links_root.parent()?;
    let project_dir = local_nm.parent()?;
    if !local_nm
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
        || !local_links_root
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
    {
        return None;
    }
    let text = lpm_common::read_text_file_capped_nofollow(manifest_path, 16 * 1024 * 1024).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let rel = value.get("virtual_store_rel")?.as_str()?;
    if rel.is_empty() || rel == "." {
        return Some(local_links_root.to_path_buf());
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::Prefix(_)))
    {
        return None;
    }
    let candidate = normalize_lexical_path(&local_links_root.join(rel_path));
    if candidate.file_name().and_then(|n| n.to_str()) != Some(".lpm")
        || candidate
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            != Some("node_modules")
    {
        return None;
    }
    let candidate_nm = candidate.parent()?;
    let candidate_root = candidate_nm.parent()?;
    if !candidate_nm
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
        || !candidate
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
    {
        return None;
    }
    // Shared virtual store must belong to an ancestor directory of `project_dir`,
    // never an unrelated sibling project reached via `../victim/node_modules/.lpm`.
    let canon_project = project_dir.canonicalize().ok()?;
    let canon_root = candidate_root.canonicalize().ok()?;
    canon_project.starts_with(&canon_root).then_some(candidate)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn link_dir_under_root(target: &Path, root: &Path) -> Option<PathBuf> {
    for ancestor in target.ancestors() {
        if ancestor.parent() == Some(root) {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

fn link_dir_from_target(target: &Path, links_root: &Path) -> Option<PathBuf> {
    if let Some(dir) = link_dir_under_root(target, links_root) {
        return Some(dir);
    }
    let canonical_links_root = links_root.canonicalize().ok()?;
    if let Some(dir) = link_dir_under_root(target, &canonical_links_root) {
        return Some(dir);
    }
    let canonical_target = target.canonicalize().ok()?;
    link_dir_under_root(&canonical_target, &canonical_links_root)
}

fn link_dir_from_compatibility_root(
    target: &Path,
    compatibility_root: &Path,
    links_root: &Path,
) -> Option<PathBuf> {
    for ancestor in target.ancestors() {
        if ancestor.parent() == Some(compatibility_root) {
            return ancestor
                .file_name()
                .map(|entry_name| links_root.join(entry_name));
        }
    }
    None
}

/// Index-aware variant of [`find_installed_package_baseline`]. Hits
/// the pre-built [`V2BaselineIndex`] for v2/v3 in O(1); falls back to
/// the same v1 lookup as the legacy helper on a virtual-store miss. Returns
/// `None` when neither store has the package — same shape as the
/// `Result<Option<…>, _>` of the legacy call, except construction
/// errors are absorbed at index-build time so per-package callers
/// don't have to thread a `Result` through hot loops.
pub fn find_installed_package_baseline_indexed(
    index: &V2BaselineIndex,
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
) -> Option<InstalledPackageBaseline> {
    if let Some(b) = index.lookup(name, version) {
        return Some(b.clone());
    }
    let store_v1 = PackageStore::from_root(lpm_root);
    let pkg_dir = store_v1.package_dir(name, version);
    if pkg_dir.exists()
        && let Some(integrity) = read_stored_integrity(&pkg_dir)
    {
        return Some(InstalledPackageBaseline {
            package_dir: pkg_dir.clone(),
            pristine_dir: pkg_dir,
            integrity,
            layout: PackageBaselineLayout::V1,
        });
    }
    None
}

/// Resolve an indexed baseline using the source integrity when available.
///
/// An integrity-qualified virtual-store miss does not fall back to a coordinate-only
/// match because that could select different bytes from another registry.
/// The v1 fallback is accepted only when its recorded integrity matches.
pub fn find_installed_package_baseline_by_identity_indexed(
    index: &V2BaselineIndex,
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
    integrity: Option<&str>,
) -> Option<InstalledPackageBaseline> {
    let Some(expected_integrity) = integrity else {
        return find_installed_package_baseline_indexed(index, lpm_root, name, version);
    };

    if let Some(baseline) = index.lookup_by_integrity(expected_integrity) {
        return Some(baseline.clone());
    }

    let store_v1 = PackageStore::from_root(lpm_root);
    let package_dir = store_v1.package_dir(name, version);
    let recorded_integrity = read_stored_integrity(&package_dir)?;
    if recorded_integrity != expected_integrity {
        return None;
    }

    Some(InstalledPackageBaseline {
        package_dir: package_dir.clone(),
        pristine_dir: package_dir,
        integrity: recorded_integrity,
        layout: PackageBaselineLayout::V1,
    })
}

/// Resolve a package's installed source bytes + integrity in a
/// store-version-agnostic way. Prefers the default v2 store, then v3, and falls back to
/// v1 if no virtual-store link entry matches.
///
/// Designed for downstream commands that read package metadata or
/// source files post-install — `lpm patch`, `lpm patch-commit`,
/// `lpm rebuild`, `lpm approve-scripts --show-scripts` — which must
/// not blindly call [`PackageStore::package_dir`] (v1-only) under virtual-store
/// installs.
///
/// **Multi-source-same-coords:** when two distinct sources share
/// `(name, version)` and produce different graph keys, this helper
/// picks the lexicographically smallest matching virtual-store link entry.
///
/// The lex sort buys **reproducibility, not plant-attack defense.**
/// Across runs, across filesystems (read_dir is inode-order on
/// ext4/APFS and undefined elsewhere), and across the indexed +
/// non-indexed variants of this lookup, the same input store now
/// yields the same hit — patches/rebuilds become deterministic
/// instead of inode-order-dependent. A same-UID local attacker
/// who can plant `<links_root>/A@1.0.0+0000000000000000/` with
/// a crafted sidecar will still win first-match deterministically
/// (a `0000…`-prefixed graph-key suffix sorts before legitimate
/// sha256-derived hex), and arguably more reliably than under
/// inode-order luck — the lex sort does NOT close that attack.
/// The actual defense against same-UID plants is the
/// `(name, version, wrapper_id)` lookup tracked separately, which
/// will require `wrapper_id` to flow through the lockfile;
/// canonical ordering is the reproducibility pin in the meantime.
pub fn find_installed_package_baseline(
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
) -> Result<Option<InstalledPackageBaseline>, LpmError> {
    find_installed_package_baseline_impl(lpm_root, name, version, None, false)
}

/// Resolve a coordinate-only baseline only when one source integrity owns those coordinates.
pub fn find_unique_installed_package_baseline(
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
) -> Result<Option<InstalledPackageBaseline>, LpmError> {
    find_installed_package_baseline_impl(lpm_root, name, version, None, true)
}

/// Resolve an installed baseline while retaining source identity when an integrity is available.
///
/// Virtual-store directory names are filtered by package coordinates before sidecars are parsed.
/// Among valid matching entries, the lexicographically smallest link path wins. An integrity-
/// qualified lookup never falls back to bytes with a different source integrity.
pub fn find_installed_package_baseline_by_identity(
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
    expected_integrity: Option<&str>,
) -> Result<Option<InstalledPackageBaseline>, LpmError> {
    find_installed_package_baseline_impl(lpm_root, name, version, expected_integrity, false)
}

fn find_installed_package_baseline_impl(
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
    expected_integrity: Option<&str>,
    reject_ambiguous_identity: bool,
) -> Result<Option<InstalledPackageBaseline>, LpmError> {
    let safe_name = name.replace(['/', '\\'], "+");
    let mut entry_prefix = String::with_capacity(safe_name.len() + version.len() + 2);
    entry_prefix.push_str(&safe_name);
    entry_prefix.push('@');
    entry_prefix.push_str(version);
    entry_prefix.push('+');

    let ambiguous_identity_error = || {
        LpmError::Store(format!(
            "multiple source identities are installed for {name}@{version}; use a project lockfile that selects one source"
        ))
    };
    let mut selected_across_stores: Option<InstalledPackageBaseline> = None;
    for store_version in [crate::StoreVersion::V2, crate::StoreVersion::V3] {
        let store_v2 = crate::v2::Store::from_lpm_root_for_version(lpm_root, store_version);
        keep_tiers_private(&store_v2).map_err(|error| LpmError::Store(error.to_string()))?;
        let links_root = store_v2.paths().links_root();
        let mut selected: Option<InstalledPackageBaseline> = None;
        let mut selected_link_dir: Option<PathBuf> = None;
        let mut invalid_object: Option<PathBuf> = None;
        let links_read_dir = match std::fs::read_dir(&links_root) {
            Ok(read_dir) => Some(read_dir),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(LpmError::Store(format!(
                    "failed to enumerate virtual-store links root at {}: {error}",
                    links_root.display()
                )));
            }
        };
        if let Some(read_dir) = links_read_dir {
            for entry in read_dir.flatten() {
                let entry_name = entry.file_name();
                let Some(entry_name) = entry_name.to_str() else {
                    continue;
                };
                if !entry_name.starts_with(&entry_prefix) {
                    continue;
                }
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_symlink() || !file_type.is_dir() {
                    continue;
                }
                let link_dir = entry.path();
                let Ok(meta) = crate::v2::LinkMeta::read_from(&link_dir) else {
                    continue;
                };
                if meta.name != name
                    || meta.version != version
                    || expected_integrity.is_some_and(|expected| meta.source_sri != expected)
                {
                    continue;
                }
                let package_dir = link_dir.join("node_modules").join(name);
                if !is_real_directory(&package_dir) {
                    continue;
                }
                let pristine_dir = match store_v2.paths().resolved_object_dir(&meta.source_sri) {
                    Ok(path) if is_real_directory(&path) => path,
                    Ok(path) => {
                        invalid_object.get_or_insert(path);
                        continue;
                    }
                    Err(_) => {
                        invalid_object
                            .get_or_insert_with(|| store_v2.paths().root().join(&meta.object_path));
                        continue;
                    }
                };
                if reject_ambiguous_identity
                    && selected
                        .as_ref()
                        .is_some_and(|current| current.integrity != meta.source_sri)
                {
                    return Err(ambiguous_identity_error());
                }
                if selected_link_dir
                    .as_ref()
                    .is_some_and(|current| current <= &link_dir)
                {
                    continue;
                }
                selected_link_dir = Some(link_dir);
                selected = Some(InstalledPackageBaseline {
                    package_dir,
                    pristine_dir,
                    integrity: meta.source_sri,
                    layout: PackageBaselineLayout::V2,
                });
            }
        }
        if let Some(selected) = selected {
            if !reject_ambiguous_identity {
                return Ok(Some(selected));
            }
            if selected_across_stores
                .as_ref()
                .is_some_and(|current| current.integrity != selected.integrity)
            {
                return Err(ambiguous_identity_error());
            }
            selected_across_stores.get_or_insert(selected);
        }
        if let Some(path) = invalid_object
            && selected_across_stores.is_none()
        {
            return Err(LpmError::Store(format!(
                "virtual-store baseline object is missing or unsafe at {}",
                path.display()
            )));
        }

        // Under project-local virtual stores, packages live in `v2/objects/<sri>/`
        // rather than a global `v2/links/` tier. Consult the immutable objects tier
        // when no global link entry matched.
        if let Some(expected_sri) = expected_integrity {
            if let Ok(object_dir) = store_v2.paths().resolved_object_dir(expected_sri)
                && is_real_directory(&object_dir)
                && object_dir_matches_coords(&object_dir, name, version)
            {
                let candidate = InstalledPackageBaseline {
                    package_dir: object_dir.clone(),
                    pristine_dir: object_dir,
                    integrity: expected_sri.to_string(),
                    layout: PackageBaselineLayout::V2,
                };
                if !reject_ambiguous_identity {
                    return Ok(Some(candidate));
                }
                if selected_across_stores
                    .as_ref()
                    .is_some_and(|current| current.integrity != candidate.integrity)
                {
                    return Err(ambiguous_identity_error());
                }
                selected_across_stores.get_or_insert(candidate);
            }
        } else if let Ok(object_entries) = std::fs::read_dir(store_v2.paths().objects_root()) {
            let mut selected_object: Option<InstalledPackageBaseline> = None;
            let mut selected_object_dir: Option<PathBuf> = None;
            let mut seen_sris: HashSet<String> = HashSet::new();
            let mut seen_stems: HashSet<std::ffi::OsString> = HashSet::new();
            let mut consider_object_candidate =
                |object_dir: PathBuf, integrity: String| -> Result<(), LpmError> {
                    if reject_ambiguous_identity
                        && selected_object
                            .as_ref()
                            .is_some_and(|current| current.integrity != integrity)
                    {
                        return Err(ambiguous_identity_error());
                    }
                    if selected_object_dir
                        .as_ref()
                        .is_some_and(|current| current <= &object_dir)
                    {
                        return Ok(());
                    }
                    selected_object_dir = Some(object_dir.clone());
                    selected_object = Some(InstalledPackageBaseline {
                        package_dir: object_dir.clone(),
                        pristine_dir: object_dir,
                        integrity,
                        layout: PackageBaselineLayout::V2,
                    });
                    Ok(())
                };
            for entry in object_entries.flatten() {
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_symlink() || !file_type.is_dir() {
                    continue;
                }
                seen_stems.insert(entry.file_name());
                let object_dir = entry.path();
                if !object_dir_matches_coords(&object_dir, name, version) {
                    continue;
                }
                let Some(integrity) = read_stored_integrity(&object_dir).or_else(|| {
                    crate::v2::object_record::read_object_record(&object_dir)
                        .map(|record| record.source_sri)
                }) else {
                    continue;
                };
                seen_sris.insert(integrity.clone());
                consider_object_candidate(object_dir, integrity)?;
            }
            let meta_dir = store_v2
                .paths()
                .objects_root()
                .join(crate::v2::integrity::OBJECT_METADATA_DIR);
            if is_real_directory(&meta_dir)
                && let Ok(meta_entries) = std::fs::read_dir(&meta_dir)
            {
                for entry in meta_entries.flatten() {
                    let Ok(file_type) = entry.file_type() else {
                        continue;
                    };
                    if file_type.is_symlink() || !file_type.is_file() {
                        continue;
                    }
                    let file_name = entry.file_name();
                    let Some(stem) = file_name.to_str().and_then(|s| s.strip_suffix(".json"))
                    else {
                        continue;
                    };
                    if seen_stems.contains(std::ffi::OsStr::new(stem)) {
                        continue;
                    }
                    let pseudo_object_dir = store_v2.paths().objects_root().join(stem);
                    let Some(record) =
                        crate::v2::object_record::read_object_record_with_parent_check(
                            &pseudo_object_dir,
                            false,
                        )
                    else {
                        continue;
                    };
                    if record.adopted_link_pkg_dir.is_none()
                        || !seen_sris.insert(record.source_sri.clone())
                    {
                        continue;
                    }
                    let has_identity = record.manifest_name.is_some()
                        || record.manifest_version.is_some()
                        || !record.verified_for.is_empty();
                    if has_identity && !record.matches_requested_identity(name, version) {
                        continue;
                    }
                    let Ok(resolved_dir) = store_v2.paths().resolved_object_dir(&record.source_sri)
                    else {
                        continue;
                    };
                    if !is_real_directory(&resolved_dir)
                        || !object_dir_matches_coords(&resolved_dir, name, version)
                    {
                        continue;
                    }
                    consider_object_candidate(resolved_dir, record.source_sri)?;
                }
            }
            if let Some(candidate) = selected_object {
                if !reject_ambiguous_identity {
                    return Ok(Some(candidate));
                }
                if selected_across_stores
                    .as_ref()
                    .is_some_and(|current| current.integrity != candidate.integrity)
                {
                    return Err(ambiguous_identity_error());
                }
                selected_across_stores.get_or_insert(candidate);
            }
        }
    }

    let store_v1 = PackageStore::from_root(lpm_root);
    let pkg_dir = store_v1.package_dir(name, version);
    if is_real_directory(&pkg_dir)
        && let Some(integrity) = read_stored_integrity(&pkg_dir)
        && expected_integrity.is_none_or(|expected| expected == integrity)
    {
        if reject_ambiguous_identity
            && selected_across_stores
                .as_ref()
                .is_some_and(|current| current.integrity != integrity)
        {
            return Err(ambiguous_identity_error());
        }
        if let Some(selected) = selected_across_stores {
            return Ok(Some(selected));
        }
        return Ok(Some(InstalledPackageBaseline {
            package_dir: pkg_dir.clone(),
            // Under v1 the store dir is pristine — patches mutate
            // project-private wrappers, never the v1 store. Aliasing
            // the same path here keeps the patch engine layout-agnostic
            // (read pristine bytes from `pristine_dir`, write
            // destinations via `MaterializedPackage.destination`).
            pristine_dir: pkg_dir,
            integrity,
            layout: PackageBaselineLayout::V1,
        }));
    }
    Ok(selected_across_stores)
}

fn object_dir_matches_coords(object_dir: &Path, name: &str, version: &str) -> bool {
    let Ok(bytes) = lpm_common::read_file_capped(
        &object_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    value.get("name").and_then(|v| v.as_str()) == Some(name)
        && value.get("version").and_then(|v| v.as_str()) == Some(version)
}

/// Resolve the virtual-store baseline for a single materialized package directory
/// (`<store>/v{2,3}/links/<key>/node_modules/<name>`) without walking the project
/// tree or indexing unrelated link entries.
pub fn find_v2_baseline_for_package_dir(
    package_dir: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Option<InstalledPackageBaseline> {
    for store_version in [crate::StoreVersion::V2, crate::StoreVersion::V3] {
        let store = crate::v2::Store::from_lpm_root_for_version(lpm_root, store_version);
        if let Err(error) = keep_tiers_private(&store) {
            tracing::warn!(
                "not reading installed package baseline from {}: {error}",
                store.paths().links_root().display()
            );
            continue;
        }
        let Some(entry) = link_entry_for_package_dir(&store, package_dir) else {
            continue;
        };
        let Ok(pristine_dir) = store.paths().resolved_object_dir(&entry.meta.source_sri) else {
            continue;
        };
        if !is_real_directory(&pristine_dir) {
            continue;
        }
        return Some(InstalledPackageBaseline {
            package_dir: entry.package_dir,
            pristine_dir,
            integrity: entry.meta.source_sri,
            layout: PackageBaselineLayout::V2,
        });
    }
    None
}

/// Look up an installed package's baseline using an explicit `project_dir`:
/// checks virtual-store link entries first, then ONLY
/// `<project_dir>/.lpm/hoisted-v2.json` (never walking ancestor directories
/// inside `node_modules/`).
pub fn find_v2_baseline_for_project_package_dir(
    project_dir: &Path,
    package_dir: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Option<InstalledPackageBaseline> {
    if let Some(baseline) = find_v2_baseline_for_package_dir(package_dir, lpm_root) {
        return Some(baseline);
    }
    if !package_dir
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
    {
        return None;
    }
    let manifest_path = project_dir.join(".lpm").join("hoisted-v2.json");
    if !manifest_path.is_file() {
        return None;
    }
    let index = V2BaselineIndex::for_project_hoisted_v2(project_dir, &manifest_path, lpm_root);
    let canon_pkg = package_dir
        .canonicalize()
        .unwrap_or_else(|_| package_dir.to_path_buf());
    index
        .lookup_by_package_dir(package_dir)
        .or_else(|| index.lookup_by_package_dir(&canon_pkg))
        .cloned()
}

/// The build-entry locks of virtual-store link entries that lpm is writing
/// into in place. Dropping it releases them.
#[must_use = "the link entries are only protected while this is held"]
pub struct V2LinkWrites {
    entries: Vec<LinkEntryForWrite>,
    _locks: Vec<lpm_common::SingleFileExclusiveLockHandle>,
}

impl V2LinkWrites {
    /// Remove the tree snapshot of every locked virtual-store link entry before
    /// mutating its files in place so a mid-write crash forces the next install
    /// to heal from the pristine object.
    pub fn invalidate_snapshots(&self) -> Result<(), lpm_common::LpmError> {
        for entry in &self.entries {
            crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir)?;
        }
        Ok(())
    }

    /// Return true when every locked virtual-store link entry already carries a
    /// layout-content tree snapshot bound to the current `policy`'s pristine
    /// object integrity. Used on idempotent warm installs to avoid re-hashing
    /// unchanged patched packages.
    pub fn has_matching_layout_snapshots(&self, policy: crate::v2::ObjectIntegrityPolicy) -> bool {
        self.entries.iter().all(|entry| {
            let Ok((_, expected_source)) = entry
                .store
                .object_integrity_for_sri_with_policy(&entry.meta.source_sri, policy)
            else {
                return false;
            };
            crate::v2::integrity::read_link_tree_snapshot(&entry.link_dir).is_some_and(|snapshot| {
                snapshot.content_integrity == expected_source
                    && snapshot.layout_content_integrity.is_some()
            })
        })
    }

    /// Record a layout-content tree snapshot for every locked virtual-store
    /// link entry after patching succeeds. Subsequent installs reuse the
    /// patched entry through the store's native metadata/content verification
    /// (healing any deleted or modified unpatched sibling file and refreshing
    /// edited local `file:` sources), while preventing a second project's
    /// failing install from overwriting another project's patched bytes.
    pub fn record_patched_layout_snapshots(
        &self,
        policy: crate::v2::ObjectIntegrityPolicy,
    ) -> Result<(), lpm_common::LpmError> {
        for entry in &self.entries {
            let (_, expected_source) = entry
                .store
                .object_integrity_for_sri_with_policy(&entry.meta.source_sri, policy)?;
            let actual_patched =
                crate::v2::tree_hash::compute_object_tree_integrities(&entry.package_dir)?;
            crate::v2::integrity::write_tree_snapshot_with_layout_content(
                &entry.link_dir,
                &expected_source,
                &actual_patched,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
impl V2LinkWrites {
    fn lock_count(&self) -> usize {
        self._locks.len()
    }
}

/// Prepare to write into these package directories in place. For each one
/// that is a virtual-store link entry's package, take the entry's build lock,
/// so no install checks or heals it meanwhile, and remove its tree snapshot,
/// so the next install compares the package's content with its object rather
/// than trusting an unchanged package root: a write that stops partway is
/// then repaired, not kept. Hold the result until the last write is done.
/// Locks are taken in graph-key order, so two processes preparing
/// overlapping sets can't deadlock.
pub fn begin_v2_link_writes<'a>(
    package_dirs: impl IntoIterator<Item = &'a Path>,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<V2LinkWrites, lpm_common::LpmError> {
    acquire_v2_link_writes(package_dirs, lpm_root, true)
}

/// Acquire the build-entry locks of virtual-store link entries without
/// immediately deleting their tree snapshots. Callers that are about to mutate
/// files in place must call [`V2LinkWrites::invalidate_snapshots`] before the
/// first write.
pub fn begin_v2_link_writes_preserving_snapshots<'a>(
    package_dirs: impl IntoIterator<Item = &'a Path>,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<V2LinkWrites, lpm_common::LpmError> {
    acquire_v2_link_writes(package_dirs, lpm_root, false)
}

fn acquire_v2_link_writes<'a>(
    package_dirs: impl IntoIterator<Item = &'a Path>,
    lpm_root: &lpm_common::LpmRoot,
    forget_snapshots: bool,
) -> Result<V2LinkWrites, lpm_common::LpmError> {
    let mut entries = Vec::new();
    for package_dir in package_dirs {
        if let Some(entry) = link_entry_for_write(package_dir, lpm_root)? {
            entries.push(entry);
        }
    }
    // The lock file's identity, which no spelling of the package path
    // changes: two paths to one entry take its lock once, and every process
    // takes overlapping locks in the same order.
    entries.sort_by(|left, right| left.lock_identity().cmp(&right.lock_identity()));
    entries.dedup_by(|left, right| left.lock_identity() == right.lock_identity());
    let mut locks = Vec::with_capacity(entries.len());
    for entry in &entries {
        locks.push(
            entry
                .store
                .acquire_build_entry_lock(&entry.meta.graph_key_digest_hex)?,
        );
        // Another process may have removed the entry before the lock. One it
        // replaced in place has the same path and key, and the snapshot
        // removal below applies to the replacement just the same.
        if link_entry_for_package_dir(&entry.store, &entry.package_dir).is_none() {
            return Err(lpm_common::LpmError::Store(format!(
                "the link entry for {} was removed while preparing to write into it; install again",
                entry.package_dir.display()
            )));
        }
        if forget_snapshots {
            crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir)?;
        }
    }
    Ok(V2LinkWrites {
        entries,
        _locks: locks,
    })
}

/// Drop the shallow guard of the virtual-store link entry holding
/// `package_dir`, under the entry's build lock, so the next install walks
/// the package instead of trusting its unchanged root. For scripts about to
/// run without write containment, which can edit any package the project
/// links. Best effort, and a no-op for anything that isn't a link entry's
/// package with a guarded snapshot.
pub fn drop_v2_link_guard(package_dir: &Path, lpm_root: &lpm_common::LpmRoot) {
    let Ok(Some(entry)) = link_entry_for_write(package_dir, lpm_root) else {
        return;
    };
    let Ok(_lock) = entry
        .store
        .acquire_build_entry_lock(&entry.meta.graph_key_digest_hex)
    else {
        return;
    };
    if let Some(snapshot) = crate::v2::integrity::read_link_tree_snapshot(&entry.link_dir)
        && snapshot.shallow_guard().is_some()
        && let Err(error) =
            crate::v2::integrity::drop_link_snapshot_guard(&entry.link_dir, &snapshot)
    {
        tracing::debug!(
            target = %entry.link_dir.display(),
            "virtual store: failed to drop a link guard before an unsandboxed build: {error}"
        );
    }
    // Always tombstone any warm-link-index record for this entry even when its
    // shallow guard was already absent, so a racing unlocked recorder cannot
    // leave a stale warm entry bypassing verification.
    if let Ok(bytes) = hex::decode(&entry.meta.graph_key_digest_hex)
        && let Ok(digest) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        crate::v2::warm_index::WarmLinkIndex::flush_removals_if_exists(
            entry.store.paths().root(),
            &[digest],
        );
    }
}

/// [`begin_v2_link_writes`] for one package whose link entry's build lock the
/// caller already holds.
pub fn forget_v2_link_snapshot(
    package_dir: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<(), lpm_common::LpmError> {
    if let Some(entry) = link_entry_for_write(package_dir, lpm_root)? {
        crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir)?;
    }
    Ok(())
}

struct LinkEntryForPackage {
    link_dir: PathBuf,
    meta: crate::v2::LinkMeta,
    package_dir: PathBuf,
}

struct LinkEntryForWrite {
    store: crate::v2::Store,
    link_dir: PathBuf,
    meta: crate::v2::LinkMeta,
    package_dir: PathBuf,
}

impl LinkEntryForWrite {
    fn lock_identity(&self) -> (&Path, &str) {
        (self.store.paths().root(), &self.meta.graph_key_digest_hex)
    }
}

/// The link entry of whichever virtual store holds `package_dir`, once that
/// store's links tier is known to be private. Unlike a baseline lookup, a
/// tier that can't be made private, or a path under a links tier that names
/// no complete link entry, is an error here: skipping it would leave the
/// entry trusted while lpm writes into it.
fn link_entry_for_write(
    package_dir: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<Option<LinkEntryForWrite>, lpm_common::LpmError> {
    for store_version in [crate::StoreVersion::V2, crate::StoreVersion::V3] {
        let store = crate::v2::Store::from_lpm_root_for_version(lpm_root, store_version);
        let links_root = store.paths().links_root();
        if link_dir_from_target(package_dir, &links_root).is_none() {
            continue;
        }
        crate::v2::fs_util::harden_store_tier_once(&links_root).map_err(|error| {
            lpm_common::LpmError::Store(format!(
                "failed to keep {} private before writing into {}: {error}",
                links_root.display(),
                package_dir.display()
            ))
        })?;
        let Some(entry) = link_entry_for_package_dir(&store, package_dir) else {
            return Err(lpm_common::LpmError::Store(format!(
                "{} is under the virtual store but names no complete link entry; install again",
                package_dir.display()
            )));
        };
        return Ok(Some(LinkEntryForWrite {
            store,
            link_dir: entry.link_dir,
            meta: entry.meta,
            package_dir: entry.package_dir,
        }));
    }
    if let Some(entry) = project_local_link_entry_for_package_dir(package_dir) {
        for store_version in [crate::StoreVersion::V2, crate::StoreVersion::V3] {
            let store = crate::v2::Store::from_lpm_root_for_version(lpm_root, store_version);
            if store
                .paths()
                .resolved_object_dir(&entry.meta.source_sri)
                .is_ok_and(|path| is_real_directory(&path))
            {
                return Ok(Some(LinkEntryForWrite {
                    store,
                    link_dir: entry.link_dir,
                    meta: entry.meta,
                    package_dir: entry.package_dir,
                }));
            }
        }
        let store = crate::v2::Store::from_lpm_root_for_version(lpm_root, crate::StoreVersion::V2);
        return Ok(Some(LinkEntryForWrite {
            store,
            link_dir: entry.link_dir,
            meta: entry.meta,
            package_dir: entry.package_dir,
        }));
    }
    Ok(None)
}

fn link_entry_for_package_dir(
    store: &crate::v2::Store,
    package_dir: &Path,
) -> Option<LinkEntryForPackage> {
    let links_root = store.paths().links_root();
    if let Some(link_dir) = link_dir_from_target(package_dir, &links_root) {
        return read_verified_link_entry(link_dir, package_dir);
    }
    project_local_link_entry_for_package_dir(package_dir)
}

fn project_local_link_entry_for_package_dir(package_dir: &Path) -> Option<LinkEntryForPackage> {
    let link_dir = project_local_link_dir_from_target(package_dir)?;
    read_verified_link_entry(link_dir, package_dir)
}

fn project_local_link_dir_from_target(package_dir: &Path) -> Option<PathBuf> {
    for ancestor in package_dir.ancestors() {
        let Some(parent) = ancestor.parent() else {
            continue;
        };
        if parent.file_name() == Some(std::ffi::OsStr::new(".lpm"))
            && parent.parent().and_then(Path::file_name)
                == Some(std::ffi::OsStr::new("node_modules"))
            && ancestor
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| !name.starts_with('.') && name != "node_modules")
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

fn read_verified_link_entry(link_dir: PathBuf, package_dir: &Path) -> Option<LinkEntryForPackage> {
    let meta = crate::v2::LinkMeta::read_from(&link_dir).ok()?;
    let expected_package_dir = link_dir.join("node_modules").join(&meta.name);
    if !is_real_directory(&expected_package_dir) {
        return None;
    }
    let path_matches = expected_package_dir == package_dir
        || expected_package_dir
            .canonicalize()
            .ok()
            .zip(package_dir.canonicalize().ok())
            .is_some_and(|(left, right)| left == right);
    path_matches.then_some(LinkEntryForPackage {
        link_dir,
        meta,
        package_dir: expected_package_dir,
    })
}

fn is_real_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::{LinkEntryRequest, LinkMetaPlatform, Store as V2Store};

    fn sample_meta_platform() -> LinkMetaPlatform {
        LinkMetaPlatform {
            os: "darwin".into(),
            cpu: "arm64".into(),
            libc: None,
        }
    }

    fn synthetic_sri(seed: &[u8]) -> String {
        crate::compute_sri_hash(seed)
    }

    fn write_object(store: &V2Store, sri: &str, files: &[(&str, &[u8])]) -> PathBuf {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for (path, content) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, format!("package/{path}"), &content[..])
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tarball = encoder.finish().unwrap();
        store.extract_object(sri, &tarball).unwrap()
    }

    fn sample_key(name: &str, version: &str) -> crate::v2::GraphKey {
        use crate::v2::{GraphKeyInputs, LinkerModeTag, PlatformTuple};
        let inputs = GraphKeyInputs::new(
            name,
            version,
            PlatformTuple::new("darwin", "arm64", None),
            LinkerModeTag::Isolated,
        );
        crate::v2::GraphKey::derive(&inputs)
    }
    fn populated_lodash_link(dir: &Path) -> (lpm_common::LpmRoot, PathBuf, PathBuf) {
        let lpm_root = lpm_common::LpmRoot::from_dir(dir);
        let store = V2Store::from_lpm_root(&lpm_root);
        let sri = synthetic_sri(b"baseline_writes/lodash");
        write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"lodash\",\"version\":\"4.17.21\"}",
            )],
        );
        let entry = store
            .populate_link_entry(LinkEntryRequest {
                graph_key: std::sync::Arc::new(sample_key("lodash", "4.17.21")),
                source_sri: sri.clone(),
                object_dir: store.paths().object_dir(&sri).unwrap(),
                deps: vec![],
                platform: std::sync::Arc::new(sample_meta_platform()),
            })
            .unwrap();
        let package_dir = entry.link_dir.join("node_modules").join("lodash");
        (lpm_root, entry.link_dir, package_dir)
    }

    #[test]
    fn preparing_writes_removes_the_link_entrys_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let (lpm_root, link_dir, package_dir) = populated_lodash_link(dir.path());
        assert!(crate::v2::integrity::read_link_tree_snapshot(&link_dir).is_some());

        let writes = begin_v2_link_writes([package_dir.as_path()], &lpm_root).unwrap();

        assert_eq!(writes.lock_count(), 1);
        assert!(crate::v2::integrity::read_link_tree_snapshot(&link_dir).is_none());
        assert!(!link_dir.join(".lpm-tree-snapshot.json").exists());
    }

    #[test]
    fn post_stage_patched_link_entry_is_reused_survives_failed_restage_and_heals_deleted_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let policy = crate::v2::ObjectIntegrityPolicy::Tree;
        let store = V2Store::from_lpm_root_for_version_with_object_integrity_policy(
            &lpm_root,
            crate::StoreVersion::V2,
            policy,
        );
        let sri = synthetic_sri(b"lodash-sibling-test");
        let object_dir = write_object(
            &store,
            &sri,
            &[
                ("package.json", br#"{"name":"lodash","version":"4.17.21"}"#),
                ("index.js", b"module.exports = 'original';\n"),
                ("sibling.js", b"module.exports = 'sibling';\n"),
            ],
        );
        let graph_key = std::sync::Arc::new(sample_key("lodash", "4.17.21"));
        let request = || LinkEntryRequest {
            graph_key: graph_key.clone(),
            source_sri: sri.clone(),
            object_dir: object_dir.clone(),
            deps: vec![],
            platform: std::sync::Arc::new(sample_meta_platform()),
        };

        // 1. Atomic post-stage patch + layout snapshot publishes patched bytes.
        let initial = store
            .populate_link_entry_with_post_stage(request(), |staging_pkg_dir, _| {
                std::fs::write(
                    staging_pkg_dir.join("index.js"),
                    "module.exports = 'patched';\n",
                )?;
                Ok(true)
            })
            .unwrap();
        assert!(initial.freshly_populated);
        let package_dir = initial.link_dir.join("node_modules/lodash");
        let snapshot = crate::v2::integrity::read_link_tree_snapshot(&initial.link_dir).unwrap();
        assert!(snapshot.layout_content_integrity.is_some());
        assert!(snapshot.shallow_guard().is_none());

        // 2. Subsequent populate reuses the patched entry in place.
        let reused = store
            .populate_link_entry_with_post_stage(request(), |_, _| {
                panic!("healthy patched entry must be reused without re-staging")
            })
            .unwrap();
        assert!(!reused.freshly_populated);

        // 3. A failing post-stage hook (e.g. EFBIG) under a different integrity
        // policy MUST leave the existing patched shared entry untouched.
        let source_store = V2Store::from_lpm_root_for_version_with_object_integrity_policy(
            &lpm_root,
            crate::StoreVersion::V2,
            crate::v2::ObjectIntegrityPolicy::Source,
        );
        let err = source_store
            .populate_link_entry_with_post_stage(request(), |_, _| {
                Err(lpm_common::LpmError::Io(std::io::Error::other(
                    "simulated EFBIG during patch write",
                )))
            })
            .unwrap_err();
        assert!(err.to_string().contains("simulated EFBIG"));
        assert_eq!(
            std::fs::read_to_string(package_dir.join("index.js")).unwrap(),
            "module.exports = 'patched';\n",
            "failed post-stage write must preserve existing shared patched bytes"
        );

        // 4. Reverting the patched file back to pristine bytes must NOT be
        // treated as a reusable entry for a post-stage caller; a failing repair
        // must fail in private staging without touching the shared entry.
        std::fs::write(
            package_dir.join("index.js"),
            "module.exports = 'original';\n",
        )
        .unwrap();
        let revert_err = store
            .populate_link_entry_with_post_stage(request(), |staging_pkg_dir, _| {
                std::fs::write(
                    staging_pkg_dir.join("index.js"),
                    "module.exports = 'half-patched';\n",
                )?;
                Err(lpm_common::LpmError::Io(std::io::Error::other(
                    "simulated EFBIG on reverted entry repair",
                )))
            })
            .unwrap_err();
        assert!(revert_err.to_string().contains("simulated EFBIG"));
        assert_eq!(
            std::fs::read_to_string(package_dir.join("index.js")).unwrap(),
            "module.exports = 'original';\n",
            "failed repair of reverted entry must leave shared entry untouched"
        );

        // 5. Deleting an unpatched sibling file invalidates reuse and triggers a heal.
        std::fs::remove_file(package_dir.join("sibling.js")).unwrap();
        let healed = store
            .populate_link_entry_with_post_stage(request(), |staging_pkg_dir, _| {
                std::fs::write(
                    staging_pkg_dir.join("index.js"),
                    "module.exports = 'patched';\n",
                )?;
                Ok(true)
            })
            .unwrap();
        assert!(healed.freshly_populated);
        assert_eq!(
            std::fs::read_to_string(package_dir.join("sibling.js")).unwrap(),
            "module.exports = 'sibling';\n"
        );
        assert_eq!(
            std::fs::read_to_string(package_dir.join("index.js")).unwrap(),
            "module.exports = 'patched';\n"
        );

        // 6. Forced atomic restage replaces an existing entry cleanly and
        // preserves the existing entry if its post-stage hook fails.
        let failed_force = store
            .repopulate_link_entry_with_post_stage(request(), |staging_pkg_dir, _| {
                std::fs::write(
                    staging_pkg_dir.join("index.js"),
                    "module.exports = 'corrupt-stage';\n",
                )?;
                Err(lpm_common::LpmError::Io(std::io::Error::other(
                    "simulated forced-restage failure",
                )))
            })
            .unwrap_err();
        assert!(
            failed_force
                .to_string()
                .contains("simulated forced-restage failure")
        );
        assert_eq!(
            std::fs::read_to_string(package_dir.join("index.js")).unwrap(),
            "module.exports = 'patched';\n",
            "failed forced restage must leave existing shared entry untouched"
        );

        let restaged = store
            .repopulate_link_entry_with_post_stage(request(), |staging_pkg_dir, _| {
                std::fs::write(
                    staging_pkg_dir.join("index.js"),
                    "module.exports = 'restaged-v2';\n",
                )?;
                Ok(true)
            })
            .unwrap();
        assert!(restaged.freshly_populated);
        assert_eq!(
            std::fs::read_to_string(package_dir.join("index.js")).unwrap(),
            "module.exports = 'restaged-v2';\n"
        );
        let reused_after_restage = store
            .populate_link_entry_with_post_stage(request(), |_, _| {
                panic!("forced-restaged entry must be reused without re-staging")
            })
            .unwrap();
        assert!(!reused_after_restage.freshly_populated);
    }

    #[test]
    fn record_patched_layout_snapshots_records_and_matches_layout_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let (lpm_root, link_dir, package_dir) = populated_lodash_link(dir.path());
        let policy = crate::v2::ObjectIntegrityPolicy::Source;
        let writes =
            begin_v2_link_writes_preserving_snapshots([package_dir.as_path()], &lpm_root).unwrap();
        assert!(!writes.has_matching_layout_snapshots(policy));
        std::fs::write(
            package_dir.join("index.js"),
            "module.exports = 'patched';\n",
        )
        .unwrap();
        writes.record_patched_layout_snapshots(policy).unwrap();
        assert!(writes.has_matching_layout_snapshots(policy));
        let snapshot = crate::v2::integrity::read_link_tree_snapshot(&link_dir).unwrap();
        assert!(snapshot.layout_content_integrity.is_some());
        assert!(snapshot.shallow_guard().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn preparing_writes_through_two_spellings_of_one_package_locks_its_entry_once() {
        // The store's configured root is a link, so its own paths spell the
        // entry differently from the canonical path.
        let real = tempfile::tempdir().unwrap();
        let alias = tempfile::tempdir().unwrap();
        let root = alias.path().join("lpm");
        std::os::unix::fs::symlink(real.path(), &root).unwrap();
        let (lpm_root, _link_dir, package_dir) = populated_lodash_link(&root);
        let canonical_package_dir = package_dir.canonicalize().unwrap();
        assert_ne!(package_dir, canonical_package_dir);

        let writes = begin_v2_link_writes(
            [package_dir.as_path(), canonical_package_dir.as_path()],
            &lpm_root,
        )
        .unwrap();

        assert_eq!(writes.lock_count(), 1);
    }

    #[test]
    fn preparing_writes_into_a_links_path_that_names_no_entry_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (lpm_root, link_dir, _) = populated_lodash_link(dir.path());
        let stray = link_dir
            .parent()
            .unwrap()
            .join("stray@1.0.0+0000")
            .join("node_modules")
            .join("stray");
        std::fs::create_dir_all(&stray).unwrap();

        let Err(error) = begin_v2_link_writes([stray.as_path()], &lpm_root) else {
            panic!("writes into a stray path must not be prepared");
        };

        assert!(
            error
                .to_string()
                .contains("is under the virtual store but names no complete link entry"),
            "{error}"
        );
    }

    /// Construction against an empty `~/.lpm/` directory yields an
    /// empty index. Lookup against any coords returns `None` so the
    /// index-aware helper falls through to v1 cleanly. This is the
    /// "no virtual store at all" case (pure-v1 test fixtures, fresh
    /// install populated v1 only).
    #[test]
    fn v2_baseline_index_empty_when_no_v2_links() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let index = V2BaselineIndex::build(&lpm_root).unwrap();
        assert!(index.lookup("nonexistent", "1.0.0").is_none());
    }

    /// A populated virtual store yields a hit through the indexed lookup.
    /// This is the hot path for `lpm rebuild` on default installs.
    #[test]
    fn v2_baseline_index_hits_populated_link_entry() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root).without_direct_link_rename();

        let sri = synthetic_sri(b"baseline_index/lodash");
        write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"lodash\",\"version\":\"4.17.21\"}",
            )],
        );
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: std::sync::Arc::new(sample_key("lodash", "4.17.21")),
                source_sri: sri.clone(),
                object_dir: store.paths().object_dir(&sri).unwrap(),
                deps: vec![],
                platform: std::sync::Arc::new(sample_meta_platform()),
            })
            .unwrap();

        let index = V2BaselineIndex::build(&lpm_root).unwrap();
        let hit = index
            .lookup("lodash", "4.17.21")
            .expect("populated link entry must be indexed");
        assert_eq!(hit.layout, PackageBaselineLayout::V2);
        assert_eq!(hit.integrity, sri);
        assert!(
            hit.package_dir.exists(),
            "indexed package_dir must point at a real materialization"
        );
        assert!(
            hit.pristine_dir.exists(),
            "indexed pristine_dir must point at the populated objects/<sri>/"
        );
        // Different by design under v2 — pristine_dir is the immutable
        // object dir; package_dir is the independently materialized link entry.
        assert_ne!(
            hit.package_dir, hit.pristine_dir,
            "v2 entries must surface a distinct pristine_dir"
        );
    }

    #[test]
    fn installed_package_baseline_prefers_default_v2_when_both_virtual_stores_match() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let v2 = V2Store::from_lpm_root(&lpm_root);
        let v3 = V2Store::from_lpm_root_v3(&lpm_root);
        let v2_sri = synthetic_sri(b"default-v2-baseline");
        let v3_sri = synthetic_sri(b"experimental-v3-baseline");

        for (store, sri, marker) in [
            (&v2, &v2_sri, b"v2".as_slice()),
            (&v3, &v3_sri, b"v3".as_slice()),
        ] {
            let object_dir = write_object(
                store,
                sri,
                &[
                    (
                        "package.json",
                        b"{\"name\":\"dual-store\",\"version\":\"1.0.0\"}",
                    ),
                    ("marker", marker),
                ],
            );
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: std::sync::Arc::new(sample_key("dual-store", "1.0.0")),
                    source_sri: sri.clone(),
                    object_dir,
                    deps: vec![],
                    platform: std::sync::Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }

        let baseline = find_installed_package_baseline(&lpm_root, "dual-store", "1.0.0")
            .unwrap()
            .expect("one of the virtual stores must provide the package");

        assert_eq!(baseline.integrity, v2_sri);
    }

    #[test]
    fn unique_installed_baseline_rejects_different_identities_across_virtual_store_versions() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let v2 = V2Store::from_lpm_root(&lpm_root);
        let v3 = V2Store::from_lpm_root_v3(&lpm_root);

        for (store, sri) in [
            (&v2, synthetic_sri(b"default-v2-source")),
            (&v3, synthetic_sri(b"experimental-v3-source")),
        ] {
            let object_dir = write_object(
                store,
                &sri,
                &[(
                    "package.json",
                    b"{\"name\":\"dual-source\",\"version\":\"1.0.0\"}",
                )],
            );
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: std::sync::Arc::new(sample_key("dual-source", "1.0.0")),
                    source_sri: sri,
                    object_dir,
                    deps: vec![],
                    platform: std::sync::Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }

        let error =
            find_unique_installed_package_baseline(&lpm_root, "dual-source", "1.0.0").unwrap_err();

        assert!(format!("{error}").contains("multiple source identities"));
    }

    /// `find_installed_package_baseline_indexed` falls through to v1
    /// when the index has no entry. Mirror of the legacy helper's
    /// fall-through path, but reachable via the per-loop O(1) form.
    #[test]
    fn indexed_helper_falls_through_to_v1_on_index_miss() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());

        // Seed v1 only (no v2 link entries) — index is empty, but the
        // legacy v1 fallback should still resolve the package.
        let store_v1 = PackageStore::from_root(&lpm_root);
        let pkg_dir = store_v1.package_dir("legacy", "1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join(".integrity"), "sha512-stub").unwrap();
        std::fs::write(pkg_dir.join("package.json"), r#"{"name":"legacy"}"#).unwrap();

        let index = V2BaselineIndex::build(&lpm_root).unwrap();
        let resolved =
            find_installed_package_baseline_indexed(&index, &lpm_root, "legacy", "1.0.0")
                .expect("v1 fallback must populate the result");
        assert_eq!(resolved.layout, PackageBaselineLayout::V1);
        assert_eq!(
            resolved.package_dir, resolved.pristine_dir,
            "v1 entries alias pristine_dir to package_dir (the v1 store \
             dir is never mutated by patches)"
        );
    }

    /// When two link entries legitimately share the same
    /// `(name, version)` (the patched-vs-unpatched cross-project
    /// case, or multi-source-same-coords), `V2BaselineIndex::for_project`
    /// MUST resolve to the link entry the CURRENT project's tree
    /// points at — not the first match in global directory order.
    ///
    /// Seeds two link entries for `lodash@1.0.0`, points project A's
    /// `node_modules/lodash` symlink at the SECOND one, and asserts
    /// the project-scoped index returns that one. The global walker
    /// would return whichever entry comes first in directory order
    /// — wrong half the time for project A.
    ///
    /// Without project-scoping, `lpm rebuild` in project A could
    /// read scripts / trust state from the WRONG link entry and
    /// stamp the build marker into a sibling project's store dir.
    #[cfg(unix)]
    #[test]
    fn for_project_resolves_to_the_link_entry_this_project_uses() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaPlatform};
        use lpm_common::Timestamp;

        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);

        // Seed two link entries for the same coords. Both have
        // realistic (different) graph-key dir names; both have a
        // populated package dir + sidecar. The two coexist legitimately
        // after multi-link-per-coords support (e.g. one carries `patch_fingerprint`, the other
        // doesn't).
        let v2_links_root = dir.path().join("store").join("v2").join("links");
        let entry_unpatched = v2_links_root.join("lodash@1.0.0+aaaaaaaaaaaaaaaa");
        let entry_patched = v2_links_root.join("lodash@1.0.0+bbbbbbbbbbbbbbbb");
        for (link_dir, suffix) in [
            (&entry_unpatched, "aaaaaaaaaaaaaaaa"),
            (&entry_patched, "bbbbbbbbbbbbbbbb"),
        ] {
            let sri = synthetic_sri(suffix.as_bytes());
            let object_dir = write_object(
                &store,
                &sri,
                &[(
                    "package.json",
                    b"{\"name\":\"lodash\",\"version\":\"1.0.0\"}",
                )],
            );
            let pkg_dir = link_dir.join("node_modules").join("lodash");
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::write(
                pkg_dir.join("package.json"),
                r#"{"name":"lodash","version":"1.0.0"}"#,
            )
            .unwrap();
            let meta = LinkMeta {
                schema: 1,
                graph_key: format!("lodash@1.0.0+{suffix}"),
                graph_key_digest_hex: format!("{suffix}{suffix}{suffix}{suffix}"),
                name: "lodash".into(),
                version: "1.0.0".into(),
                source_sri: sri,
                object_path: object_dir
                    .strip_prefix(store.paths().root())
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                tree_digest: None,
                linked_directory: false,
                unshared: false,
                deps: vec![],
                platform: std::sync::Arc::new(LinkMetaPlatform {
                    os: "darwin".into(),
                    cpu: "arm64".into(),
                    libc: None,
                }),
                created_at: Timestamp::now(),
                last_referenced_at: Timestamp::now(),
                tree_snapshot: None,
            };
            meta.write_to(link_dir).unwrap();
        }

        // Build project A: its `node_modules/lodash` symlinks INTO
        // the patched entry. This is the load-bearing fixture: the
        // project-scoped lookup must follow this symlink and return
        // the patched entry, never the unpatched one.
        let project = dir.path().join("project-a");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        std::os::unix::fs::symlink(
            entry_patched.join("node_modules").join("lodash"),
            project.join("node_modules").join("lodash"),
        )
        .unwrap();

        // Sanity: the global index could return either entry — that's
        // exactly the ambiguity the project-scoped lookup is meant to
        // eliminate.
        let global = V2BaselineIndex::build(&lpm_root).unwrap();
        let global_hit = global.lookup("lodash", "1.0.0").unwrap();
        let global_resolves_correctly = global_hit
            .package_dir
            .starts_with(entry_patched.join("node_modules"));
        // We don't assert which one global returns — just that the
        // project-scoped variant below is unambiguous about the right
        // answer.
        let _ = global_resolves_correctly;

        // The project-scoped index MUST land on the patched entry
        // because that's where project A's symlink resolves to. This
        let project_index = V2BaselineIndex::for_project(&project, &lpm_root);
        let project_hit = project_index
            .lookup("lodash", "1.0.0")
            .expect("project-scoped index must resolve the package");
        assert!(
            project_hit
                .package_dir
                .starts_with(entry_patched.join("node_modules")),
            "project-scoped lookup MUST return the link entry the project's \
             symlinks resolve to (patched entry), not the first global match. \
             Got: {:?}, expected under: {:?}",
            project_hit.package_dir,
            entry_patched
        );
    }

    /// The installed packages a rebuild reads and runs, and a patch copies,
    /// come from links and objects tiers an earlier release may have left
    /// open to others, which every lookup keeps to their owner before it
    /// reads anything there.
    #[cfg(target_os = "macos")]
    #[test]
    fn every_baseline_lookup_drops_access_left_on_the_store_tiers() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaPlatform};
        use lpm_common::Timestamp;

        for route in [
            "project index",
            "global index",
            "lookup",
            "lookup by identity",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
            let store = V2Store::from_lpm_root(&lpm_root);
            let links_root = dir.path().join("store").join("v2").join("links");
            let link_dir = links_root.join("lodash@1.0.0+aaaaaaaaaaaaaaaa");
            let sri = synthetic_sri(b"every_baseline_lookup_drops_access_left_on_the_store_tiers");
            let object_dir = write_object(
                &store,
                &sri,
                &[(
                    "package.json",
                    b"{\"name\":\"lodash\",\"version\":\"1.0.0\"}",
                )],
            );
            let pkg_dir = link_dir.join("node_modules").join("lodash");
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::write(
                pkg_dir.join("package.json"),
                r#"{"name":"lodash","version":"1.0.0"}"#,
            )
            .unwrap();
            LinkMeta {
                schema: 1,
                graph_key: "lodash@1.0.0+aaaaaaaaaaaaaaaa".into(),
                graph_key_digest_hex: "a".repeat(64),
                name: "lodash".into(),
                version: "1.0.0".into(),
                source_sri: sri.clone(),
                object_path: object_dir
                    .strip_prefix(store.paths().root())
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                tree_digest: None,
                linked_directory: false,
                unshared: false,
                deps: vec![],
                platform: std::sync::Arc::new(LinkMetaPlatform {
                    os: "darwin".into(),
                    cpu: "arm64".into(),
                    libc: None,
                }),
                created_at: Timestamp::now(),
                last_referenced_at: Timestamp::now(),
                tree_snapshot: None,
            }
            .write_to(&link_dir)
            .unwrap();
            let project = dir.path().join("project");
            std::fs::create_dir_all(project.join("node_modules")).unwrap();
            std::os::unix::fs::symlink(&pkg_dir, project.join("node_modules").join("lodash"))
                .unwrap();
            let objects_root = store.paths().objects_root();
            for tier in [&links_root, &objects_root] {
                let status = std::process::Command::new("/bin/chmod")
                    .args(["+a", "group:everyone allow list,search"])
                    .arg(tier)
                    .status()
                    .unwrap();
                assert!(status.success());
            }

            let found = match route {
                "project index" => V2BaselineIndex::for_project(&project, &lpm_root)
                    .lookup("lodash", "1.0.0")
                    .is_some(),
                "global index" => V2BaselineIndex::build(&lpm_root)
                    .unwrap()
                    .lookup("lodash", "1.0.0")
                    .is_some(),
                "lookup" => find_installed_package_baseline(&lpm_root, "lodash", "1.0.0")
                    .unwrap()
                    .is_some(),
                _ => find_installed_package_baseline_by_identity(
                    &lpm_root,
                    "lodash",
                    "1.0.0",
                    Some(&sri),
                )
                .unwrap()
                .is_some(),
            };

            assert!(found, "{route}");
            for tier in [&links_root, &objects_root] {
                assert!(
                    !lpm_common::macos_acl::has_extended_acl_at(tier).unwrap(),
                    "{route}: {}",
                    tier.display()
                );
            }
        }
    }

    /// Direct-bin compatibility rewires `node_modules/<pkg>` to a
    /// project-local copy under `node_modules/.lpm/compat/<key>/`.
    /// Rebuild still needs to discover and mutate the owning v2 link
    /// entry, not the project-local copy.
    #[cfg(unix)]
    #[test]
    fn for_project_maps_compatibility_root_symlink_to_owning_link_entry() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaPlatform};
        use lpm_common::Timestamp;

        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);
        let sri = synthetic_sri(b"baseline_index/cli-tool");
        let object_dir = write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"cli-tool\",\"version\":\"1.0.0\"}",
            )],
        );

        let v2_links_root = dir.path().join("store").join("v2").join("links");
        let key_dir_name = "cli-tool@1.0.0+dddddddddddddddd";
        let entry = v2_links_root.join(key_dir_name);
        let link_pkg = entry.join("node_modules").join("cli-tool");
        std::fs::create_dir_all(&link_pkg).unwrap();
        std::fs::write(
            link_pkg.join("package.json"),
            r#"{"name":"cli-tool","version":"1.0.0","bin":{"cli-tool":"bin/cli.js"}}"#,
        )
        .unwrap();
        let meta = LinkMeta {
            schema: 1,
            graph_key: key_dir_name.into(),
            graph_key_digest_hex:
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            name: "cli-tool".into(),
            version: "1.0.0".into(),
            source_sri: sri,
            object_path: object_dir
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![],
            platform: std::sync::Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        };
        meta.write_to(&entry).unwrap();

        let project = dir.path().join("project");
        let nm = project.join("node_modules");
        let compat_pkg = nm
            .join(".lpm")
            .join("compat")
            .join(key_dir_name)
            .join("node_modules")
            .join("cli-tool");
        std::fs::create_dir_all(&compat_pkg).unwrap();
        std::fs::write(
            compat_pkg.join("package.json"),
            r#"{"name":"cli-tool","version":"1.0.0"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&compat_pkg, nm.join("cli-tool")).unwrap();

        let index = V2BaselineIndex::for_project(&project, &lpm_root);
        let hit = index
            .lookup("cli-tool", "1.0.0")
            .expect("compatibility root symlink must seed the owning link entry");
        assert!(
            hit.package_dir.starts_with(entry.join("node_modules")),
            "compatibility root must map back to the v2 link entry; got {:?}",
            hit.package_dir
        );
    }

    /// `for_project` reaches transitive dependencies via the BFS over
    /// `LinkMeta.deps`. The seed is the project's direct symlink; the
    /// transitive's link entry is reconstructed from the seed
    /// sidecar's `target_graph_key` digest (16-hex prefix) + name +
    /// version.
    ///
    /// Without this, `live_package_dir_with_v2`'s transitive fallback
    /// (which today routes through `Store::find_link_package_dir`'s
    /// global first-match) would still be ambiguous after multi-link-per-coords support.
    #[cfg(unix)]
    #[test]
    fn for_project_reaches_transitive_via_link_meta_deps() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaDep, LinkMetaPlatform};
        use lpm_common::Timestamp;

        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);

        let v2_links_root = dir.path().join("store").join("v2").join("links");

        // Transitive: `tslib@2.0.0` lives in its own link entry, never
        // symlinked at the project root.
        let tslib_short = "1111111111111111";
        let tslib_full = format!("{tslib_short}{tslib_short}{tslib_short}{tslib_short}");
        let tslib_entry = v2_links_root.join(format!("tslib@2.0.0+{tslib_short}"));
        let tslib_sri = synthetic_sri(b"baseline_index/tslib");
        let tslib_object_dir = write_object(
            &store,
            &tslib_sri,
            &[(
                "package.json",
                b"{\"name\":\"tslib\",\"version\":\"2.0.0\"}",
            )],
        );
        let tslib_pkg = tslib_entry.join("node_modules").join("tslib");
        std::fs::create_dir_all(&tslib_pkg).unwrap();
        std::fs::write(
            tslib_pkg.join("package.json"),
            r#"{"name":"tslib","version":"2.0.0"}"#,
        )
        .unwrap();
        let tslib_meta = LinkMeta {
            schema: 1,
            graph_key: format!("tslib@2.0.0+{tslib_short}"),
            graph_key_digest_hex: tslib_full.clone(),
            name: "tslib".into(),
            version: "2.0.0".into(),
            source_sri: tslib_sri,
            object_path: tslib_object_dir
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![],
            platform: std::sync::Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        };
        tslib_meta.write_to(&tslib_entry).unwrap();

        // Direct: `consumer@1.0.0` is a project root dep that depends
        // on tslib. Its `LinkMeta.deps` carries tslib's full digest.
        let consumer_short = "2222222222222222";
        let consumer_entry = v2_links_root.join(format!("consumer@1.0.0+{consumer_short}"));
        let consumer_sri = synthetic_sri(b"baseline_index/consumer");
        let consumer_object_dir = write_object(
            &store,
            &consumer_sri,
            &[(
                "package.json",
                b"{\"name\":\"consumer\",\"version\":\"1.0.0\"}",
            )],
        );
        let consumer_pkg = consumer_entry.join("node_modules").join("consumer");
        std::fs::create_dir_all(&consumer_pkg).unwrap();
        std::fs::write(
            consumer_pkg.join("package.json"),
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"tslib":"2.0.0"}}"#,
        )
        .unwrap();
        let consumer_meta = LinkMeta {
            schema: 1,
            graph_key: format!("consumer@1.0.0+{consumer_short}"),
            graph_key_digest_hex: format!(
                "{consumer_short}{consumer_short}{consumer_short}{consumer_short}"
            ),
            name: "consumer".into(),
            version: "1.0.0".into(),
            source_sri: consumer_sri,
            object_path: consumer_object_dir
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![LinkMetaDep {
                local: "tslib".into(),
                target_graph_key: tslib_full,
                target_name: "tslib".into(),
                target_version: "2.0.0".into(),
            }],
            platform: std::sync::Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        };
        consumer_meta.write_to(&consumer_entry).unwrap();

        // Project: only the consumer is symlinked at the root; tslib
        // is reachable ONLY via `consumer`'s sidecar deps.
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        std::os::unix::fs::symlink(
            consumer_entry.join("node_modules").join("consumer"),
            project.join("node_modules").join("consumer"),
        )
        .unwrap();

        let index = V2BaselineIndex::for_project(&project, &lpm_root);
        let consumer_hit = index.lookup("consumer", "1.0.0").unwrap();
        assert!(
            consumer_hit
                .package_dir
                .starts_with(consumer_entry.join("node_modules"))
        );
        let tslib_hit = index
            .lookup("tslib", "2.0.0")
            .expect("BFS through LinkMeta.deps must reach the transitive");
        assert!(
            tslib_hit
                .package_dir
                .starts_with(tslib_entry.join("node_modules")),
            "transitive lookup MUST land on tslib's link entry, not anywhere \
             else (got: {:?}, expected under {:?})",
            tslib_hit.package_dir,
            tslib_entry,
        );
    }

    /// Scoped direct deps live under `node_modules/@scope/pkg`, so the
    /// project root contains a real `@scope/` directory and the actual
    /// package symlink is nested one level deeper. `for_project` must
    /// seed from that nested symlink too, otherwise rebuild / install-
    /// hint silently skip the entire scoped direct-dependency surface.
    #[cfg(unix)]
    #[test]
    fn for_project_includes_scoped_direct_dependencies() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaPlatform};
        use lpm_common::Timestamp;

        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);
        let sri = synthetic_sri(b"baseline_index/scoped");
        let object_dir = write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"@scope/pkg\",\"version\":\"1.0.0\"}",
            )],
        );

        let v2_links_root = dir.path().join("store").join("v2").join("links");
        let entry = v2_links_root.join("@scope+pkg@1.0.0+cccccccccccccccc");
        let pkg_dir = entry.join("node_modules").join("@scope/pkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"@scope/pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        let meta = LinkMeta {
            schema: 1,
            graph_key: "@scope+pkg@1.0.0+cccccccccccccccc".into(),
            graph_key_digest_hex:
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
            name: "@scope/pkg".into(),
            version: "1.0.0".into(),
            source_sri: sri,
            object_path: object_dir
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![],
            platform: std::sync::Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        };
        meta.write_to(&entry).unwrap();

        let project = dir.path().join("project");
        let project_scope_dir = project.join("node_modules").join("@scope");
        std::fs::create_dir_all(&project_scope_dir).unwrap();
        std::os::unix::fs::symlink(
            entry.join("node_modules").join("@scope/pkg"),
            project_scope_dir.join("pkg"),
        )
        .unwrap();

        let index = V2BaselineIndex::for_project(&project, &lpm_root);
        let hit = index
            .lookup("@scope/pkg", "1.0.0")
            .expect("scoped direct dependency must seed the project-scoped index");
        assert!(
            hit.package_dir.starts_with(entry.join("node_modules")),
            "scoped direct dep must resolve to its link entry; got {:?}",
            hit.package_dir
        );
    }

    /// Multi-coords collision: when two link entries share the same
    /// `(name, version)` (multi-source-same-coords or peer-divergent),
    /// the index keeps the FIRST entry seen — exactly matching the
    /// legacy linear scan's tie-breaking. Without this, a re-index
    /// could expose a different first-match across runs.
    #[test]
    fn v2_baseline_index_first_match_wins_for_duplicate_coords() {
        // The legacy `find_installed_package_baseline` scanned in
        // `iter_link_entries()` directory order and returned the
        // first match. The index must preserve that contract — a
        // duplicate insert must NOT overwrite the first hit.
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);

        // Two link entries for the same `(react, 18.0.0)` under
        // distinct graph keys (peer-divergent inputs differ in
        // `with_root_link_names` to fork the digest).
        use crate::v2::{GraphKeyInputs, LinkerModeTag, PlatformTuple};
        let key_a = crate::v2::GraphKey::derive(
            &GraphKeyInputs::new(
                "react",
                "18.0.0",
                PlatformTuple::new("darwin", "arm64", None),
                LinkerModeTag::Isolated,
            )
            .with_root_link_names(Some(vec!["react".into()])),
        );
        let key_b = crate::v2::GraphKey::derive(
            &GraphKeyInputs::new(
                "react",
                "18.0.0",
                PlatformTuple::new("darwin", "arm64", None),
                LinkerModeTag::Isolated,
            )
            .with_root_link_names(Some(vec!["react".into(), "alias".into()])),
        );
        assert_ne!(key_a, key_b, "fixture must produce divergent keys");

        let sri = synthetic_sri(b"baseline_index/react");
        write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"react\",\"version\":\"18.0.0\"}",
            )],
        );
        for key in [std::sync::Arc::new(key_a), std::sync::Arc::new(key_b)] {
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: key,
                    source_sri: sri.clone(),
                    object_dir: store.paths().object_dir(&sri).unwrap(),
                    deps: vec![],
                    platform: std::sync::Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }

        let index = V2BaselineIndex::build(&lpm_root).unwrap();
        let hit = index
            .lookup("react", "18.0.0")
            .expect("either entry should satisfy the lookup");
        assert!(
            index.lookup_by_integrity(&sri).is_none(),
            "an integrity shared by multiple materializations is not an exact identity"
        );
        // Re-build and confirm the same entry wins. Stable
        // first-match-wins in the face of multi-entry coords.
        let index2 = V2BaselineIndex::build(&lpm_root).unwrap();
        let hit2 = index2.lookup("react", "18.0.0").unwrap();
        assert_eq!(
            hit.package_dir, hit2.package_dir,
            "rebuilding the index against the same disk state must \
             preserve first-match identity"
        );
    }

    /// `find_installed_package_baseline` must return a result
    /// keyed by lexicographic ordering of link-dir paths, not
    /// `read_dir`'s filesystem-order accident. A same-UID attacker
    /// who plants a link entry whose path sorts before the
    /// legitimate one must not be able to win the first-match race
    /// merely by getting their inode allocated earlier.
    #[test]
    fn find_installed_package_baseline_returns_lex_smallest_match_on_coord_collision() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);

        use crate::v2::{GraphKeyInputs, LinkerModeTag, PlatformTuple};
        let key_a = crate::v2::GraphKey::derive(
            &GraphKeyInputs::new(
                "react",
                "18.0.0",
                PlatformTuple::new("darwin", "arm64", None),
                LinkerModeTag::Isolated,
            )
            .with_root_link_names(Some(vec!["react".into()])),
        );
        let key_b = crate::v2::GraphKey::derive(
            &GraphKeyInputs::new(
                "react",
                "18.0.0",
                PlatformTuple::new("darwin", "arm64", None),
                LinkerModeTag::Isolated,
            )
            .with_root_link_names(Some(vec!["react".into(), "alias".into()])),
        );
        assert_ne!(key_a, key_b);

        let sri = synthetic_sri(b"deterministic_baseline/react");
        write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"react\",\"version\":\"18.0.0\"}",
            )],
        );
        for key in [std::sync::Arc::new(key_a), std::sync::Arc::new(key_b)] {
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: key,
                    source_sri: sri.clone(),
                    object_dir: store.paths().object_dir(&sri).unwrap(),
                    deps: vec![],
                    platform: std::sync::Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }

        // Discover what the canonical winner SHOULD be — the
        // lex-smallest link_dir among the two-coord matches.
        let entries: Vec<_> = store.iter_link_entries().unwrap().collect();
        let matching: Vec<_> = entries
            .iter()
            .filter(|(_, m)| m.name == "react" && m.version == "18.0.0")
            .map(|(d, _)| d.clone())
            .collect();
        assert_eq!(
            matching.len(),
            2,
            "fixture must yield two link entries for the colliding coords"
        );
        let expected = matching.iter().min().unwrap().clone();

        let hit = find_installed_package_baseline(&lpm_root, "react", "18.0.0")
            .unwrap()
            .expect("must match one of the link entries");
        let hit_link_dir = hit
            .package_dir
            .ancestors()
            .nth(2)
            .expect("link_dir is grandparent of package_dir")
            .to_path_buf();
        assert_eq!(
            hit_link_dir, expected,
            "find_installed_package_baseline must return the lex-smallest \
             link entry on coord collision, not read_dir order"
        );
    }

    #[test]
    fn find_v2_baseline_for_package_dir_resolves_link_entry_without_project_walk() {
        let temp = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(temp.path().join("lpm"));
        let store = V2Store::from_lpm_root(&lpm_root).without_direct_link_rename();
        let key = std::sync::Arc::new(sample_key("demo-patch-pkg", "1.0.0"));
        let sri = synthetic_sri(b"direct-v2-baseline/demo");
        write_object(
            &store,
            &sri,
            &[(
                "package.json",
                b"{\"name\":\"demo-patch-pkg\",\"version\":\"1.0.0\"}",
            )],
        );
        let object_dir = store.paths().object_dir(&sri).unwrap();
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: std::sync::Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object_dir.clone(),
                deps: vec![],
                platform: std::sync::Arc::new(sample_meta_platform()),
            })
            .unwrap();

        let package_dir = store.paths().link_package_dir(&key);
        let builds_before = V2BaselineIndex::thread_project_index_builds();
        let resolved = find_v2_baseline_for_package_dir(&package_dir, &lpm_root)
            .expect("must resolve direct virtual-store package baseline");
        assert_eq!(
            V2BaselineIndex::thread_project_index_builds(),
            builds_before,
            "direct lookup must not run V2BaselineIndex::for_project"
        );
        assert_eq!(resolved.integrity, sri);
        assert_eq!(resolved.layout, PackageBaselineLayout::V2);
        assert_eq!(
            resolved.pristine_dir.canonicalize().unwrap(),
            object_dir.canonicalize().unwrap()
        );
        assert_eq!(
            resolved.package_dir.canonicalize().unwrap(),
            package_dir.canonicalize().unwrap()
        );

        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        assert!(
            find_v2_baseline_for_package_dir(&outside, &lpm_root).is_none(),
            "outside-store directory must not resolve a virtual-store baseline"
        );
    }

    /// A link entry for `name@1.0.0` in `store`, whose folder name ends in
    /// `short` and whose graph digest is `digest`, depending on the entries
    /// named in `deps` (name, folder suffix, digest).
    #[cfg(unix)]
    fn write_link_entry(
        store: &V2Store,
        name: &str,
        short: &str,
        digest: &str,
        deps: &[(&str, &str)],
    ) -> PathBuf {
        use crate::v2::link_meta::{LinkMeta, LinkMetaDep, LinkMetaPlatform};

        let graph_key = format!("{name}@1.0.0+{short}");
        let entry = store.paths().links_root().join(&graph_key);
        let sri = synthetic_sri(graph_key.as_bytes());
        let object_dir = write_object(store, &sri, &[("package.json", b"{}")]);
        std::fs::create_dir_all(entry.join("node_modules").join(name)).unwrap();
        LinkMeta {
            schema: 1,
            graph_key,
            graph_key_digest_hex: digest.into(),
            name: name.into(),
            version: "1.0.0".into(),
            source_sri: sri,
            object_path: object_dir
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: deps
                .iter()
                .map(|(dep, dep_digest)| LinkMetaDep {
                    local: (*dep).into(),
                    target_graph_key: (*dep_digest).into(),
                    target_name: (*dep).into(),
                    target_version: "1.0.0".into(),
                })
                .collect(),
            platform: std::sync::Arc::new(LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
            created_at: lpm_common::Timestamp::now(),
            last_referenced_at: lpm_common::Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&entry)
        .unwrap();
        entry
    }

    /// Each package directory a project reaches, from a v2 and a v3 entry
    /// that share a graph digest alike, and from an entry reached only
    /// through another's dependency edge.
    #[cfg(unix)]
    #[test]
    fn a_project_index_lists_every_package_directory_it_reaches_once() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let v2 = crate::v2::Store::from_lpm_root_for_version(&lpm_root, crate::StoreVersion::V2);
        let v3 = crate::v2::Store::from_lpm_root_for_version(&lpm_root, crate::StoreVersion::V3);
        let shared_digest = "1111111111111111".repeat(4);
        let transitive_digest = "3333333333333333".repeat(4);
        let transitive = write_link_entry(
            &v2,
            "transitive",
            "3333333333333333",
            &transitive_digest,
            &[],
        );
        let in_v2 = write_link_entry(
            &v2,
            "in-v2",
            "1111111111111111",
            &shared_digest,
            &[("transitive", &transitive_digest)],
        );
        let in_v3 = write_link_entry(&v3, "in-v3", "1111111111111111", &shared_digest, &[]);
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        for (entry, name) in [(&in_v2, "in-v2"), (&in_v3, "in-v3")] {
            std::os::unix::fs::symlink(
                entry.join("node_modules").join(name),
                project.join("node_modules").join(name),
            )
            .unwrap();
        }

        let index = V2BaselineIndex::for_project(&project, &lpm_root);
        let mut reached: Vec<_> = index.materialized_package_dirs().collect();
        reached.sort_unstable();
        let mut expected = vec![
            in_v2.join("node_modules/in-v2"),
            in_v3.join("node_modules/in-v3"),
            transitive.join("node_modules/transitive"),
        ];
        expected.sort_unstable();
        assert_eq!(reached, expected);
        assert_eq!(
            index.materializations().count(),
            2,
            "lookups keep one entry per graph digest"
        );
    }

    /// A linked folder's store entry leads to the user's own folder, not to
    /// stored content, so the walk lists no package directory for it,
    /// whether the project links it or reaches it through a dependency.
    #[cfg(unix)]
    #[test]
    fn a_project_index_never_lists_a_linked_folders_entry() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let v2 = crate::v2::Store::from_lpm_root_for_version(&lpm_root, crate::StoreVersion::V2);
        let member_digest = "5555555555555555".repeat(4);
        let member = write_link_entry(&v2, "member", "5555555555555555", &member_digest, &[]);
        let folder = dir.path().join("workspace").join("member");
        std::fs::create_dir_all(&folder).unwrap();
        let member_package_dir = member.join("node_modules").join("member");
        std::fs::remove_dir_all(&member_package_dir).unwrap();
        std::os::unix::fs::symlink(&folder, &member_package_dir).unwrap();
        let sidecar = crate::v2::link_meta::LinkMeta::read_from(&member)
            .unwrap()
            .for_linked_directory();
        sidecar.write_to(&member).unwrap();
        let dependent_digest = "6666666666666666".repeat(4);
        let dependent = write_link_entry(
            &v2,
            "dependent",
            "6666666666666666",
            &dependent_digest,
            &[("member", &member_digest)],
        );
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        for (entry, name) in [(&dependent, "dependent"), (&member, "member")] {
            std::os::unix::fs::symlink(
                entry.join("node_modules").join(name),
                project.join("node_modules").join(name),
            )
            .unwrap();
        }

        let index = V2BaselineIndex::for_project(&project, &lpm_root);
        let reached: Vec<_> = index.materialized_package_dirs().collect();
        assert_eq!(reached, vec![dependent.join("node_modules/dependent")]);
    }

    #[test]
    fn for_project_reads_flat_hoisted_v2_manifest_for_root_and_nested_copies() {
        let dir = tempfile::TempDir::new().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path().join("home"));
        let store = crate::v2::Store::from_lpm_root(&lpm_root);

        let root_sri = synthetic_sri(b"hoisted_v2_baseline/debug@4");
        let nested_sri = synthetic_sri(b"hoisted_v2_baseline/debug@2");
        let root_obj = store.paths().object_dir(&root_sri).unwrap();
        let nested_obj = store.paths().object_dir(&nested_sri).unwrap();
        std::fs::create_dir_all(&root_obj).unwrap();
        std::fs::create_dir_all(&nested_obj).unwrap();
        std::fs::write(
            root_obj.join("package.json"),
            r#"{"name":"debug","version":"4.3.7"}"#,
        )
        .unwrap();
        std::fs::write(
            nested_obj.join("package.json"),
            r#"{"name":"debug","version":"2.6.9"}"#,
        )
        .unwrap();

        let project = dir.path().join("project");
        let root_pkg_dir = project.join("node_modules/debug");
        let nested_pkg_dir =
            project.join("node_modules/electron-squirrel-startup/node_modules/debug");
        std::fs::create_dir_all(&root_pkg_dir).unwrap();
        std::fs::create_dir_all(&nested_pkg_dir).unwrap();
        std::fs::create_dir_all(project.join(".lpm")).unwrap();
        let inst_root = lpm_common::PackageInstanceId::derive("debug", "4.3.7", "registry", "root");
        let inst_nested =
            lpm_common::PackageInstanceId::derive("debug", "2.6.9", "registry", "nested");
        let nested_pkg_dir_b = project.join("node_modules/other-pkg/node_modules/debug");
        std::fs::create_dir_all(&nested_pkg_dir_b).unwrap();
        let manifest = serde_json::json!({
            "schema_version": 1,
            "generation_id": "gen-1",
            "entries": [
                {
                    "rel_path": "debug",
                    "name": "debug",
                    "version": "4.3.7",
                    "source_sri": root_sri,
                    "fingerprint": "fp-root",
                    "kind": "cas",
                    "instance_id": inst_root.to_string()
                },
                {
                    "rel_path": "electron-squirrel-startup/node_modules/debug",
                    "name": "debug",
                    "version": "2.6.9",
                    "source_sri": nested_sri,
                    "fingerprint": "fp-nested",
                    "kind": "cas",
                    "instance_id": inst_nested.to_string()
                },
                {
                    "rel_path": "other-pkg/node_modules/debug",
                    "name": "debug",
                    "version": "2.6.9",
                    "source_sri": nested_sri,
                    "fingerprint": "fp-nested",
                    "kind": "cas",
                    "instance_id": inst_nested.to_string()
                }
            ]
        });
        std::fs::write(
            project.join(".lpm/hoisted-v2.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let index = V2BaselineIndex::for_project(&project, &lpm_root);
        assert!(index.is_flat_hoisted());
        let root_baseline = index.lookup("debug", "4.3.7").expect("root flat baseline");
        assert_eq!(root_baseline.package_dir, root_pkg_dir);
        assert_eq!(root_baseline.pristine_dir, root_obj);
        assert_eq!(root_baseline.layout, PackageBaselineLayout::HoistedV2);

        let nested_baseline = index
            .lookup("debug", "2.6.9")
            .expect("nested flat baseline");
        assert_eq!(nested_baseline.pristine_dir, nested_obj);
        assert_eq!(nested_baseline.layout, PackageBaselineLayout::HoistedV2);

        let all_nested = index
            .lookup_all_by_instance(inst_nested)
            .expect("multi-location nested instance");
        assert_eq!(all_nested.len(), 2);

        // Flat hoisted entries must NOT produce synthetic virtual-store graph digests.
        assert!(index.graph_digest_for_package_dir(&root_pkg_dir).is_none());
        assert!(
            index
                .graph_digest_for_package_dir(&nested_pkg_dir)
                .is_none()
        );

        // Project-scoped lookup resolves nested flat copies using explicit
        // `project_dir`, while global virtual-store lookup ignores flat dirs.
        assert!(
            find_v2_baseline_for_package_dir(&nested_pkg_dir, &lpm_root).is_none(),
            "virtual-store lookup must not walk ancestors for flat hoisted manifests"
        );
        let direct_nested =
            find_v2_baseline_for_project_package_dir(&project, &nested_pkg_dir, &lpm_root)
                .expect("project-scoped lookup for nested flat copy");
        assert_eq!(direct_nested.pristine_dir, nested_obj);
        assert_eq!(direct_nested.layout, PackageBaselineLayout::HoistedV2);

        // A spoofed `.lpm/hoisted-v2.json` shipped inside a tarball under
        // `node_modules/a/` must never hijack baseline resolution for nested packages.
        let spoofed_dir = project.join("node_modules/a/.lpm");
        std::fs::create_dir_all(&spoofed_dir).unwrap();
        let spoofed_manifest = serde_json::json!({
            "schema_version": 1,
            "generation_id": "spoof",
            "entries": [{
                "rel_path": "debug",
                "name": "debug",
                "version": "4.3.7",
                "source_sri": root_sri,
                "kind": "cas"
            }]
        });
        std::fs::write(
            spoofed_dir.join("hoisted-v2.json"),
            serde_json::to_vec(&spoofed_manifest).unwrap(),
        )
        .unwrap();
        let verified_nested =
            find_v2_baseline_for_project_package_dir(&project, &nested_pkg_dir, &lpm_root).expect(
                "explicit project_dir lookup must ignore spoofed manifest inside node_modules",
            );
        assert_eq!(verified_nested.pristine_dir, nested_obj);
        assert_eq!(verified_nested.integrity, nested_sri);

        // Manifest containing an unsafe traversal rel_path must be rejected completely.
        let bad_manifest = serde_json::json!({
            "schema_version": 1,
            "generation_id": "gen-bad",
            "entries": [{
                "rel_path": "../../outside-victim",
                "name": "evil",
                "version": "1.0.0",
                "source_sri": root_sri,
                "kind": "cas"
            }]
        });
        std::fs::write(
            project.join(".lpm/hoisted-v2.json"),
            serde_json::to_vec(&bad_manifest).unwrap(),
        )
        .unwrap();
        let bad_index = V2BaselineIndex::for_project(&project, &lpm_root);
        assert!(!bad_index.is_flat_hoisted());
    }

    #[test]
    fn unique_baseline_lookup_finds_record_backed_and_adopted_v2_objects_without_integrity_marker()
    {
        let root_dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(root_dir.path().to_path_buf());
        let store = crate::v2::Store::from_lpm_root_for_version(&lpm_root, crate::StoreVersion::V2);
        let snapshot = crate::v2::integrity::TreeSnapshot::for_object_tree(
            crate::v2::tree_hash::TreeContentSchema::EntryDigestV2,
            &format!("sha256-{}", "a".repeat(64)),
            &format!("sha256-{}", "b".repeat(64)),
            &format!("sha256-{}", "c".repeat(64)),
        );

        // 1. Record-backed object under `objects/<sri>/` with NO `.integrity` marker.
        let sri_record = crate::compute_sri_hash(b"record-pkg-tarball-bytes");
        let obj_dir = store.paths().object_dir(&sri_record).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::write(
            obj_dir.join("package.json"),
            r#"{"name":"record-pkg","version":"1.2.3"}"#,
        )
        .unwrap();
        let record = crate::v2::object_record::ObjectRecord::new(
            &sri_record,
            format!("sha256-{}", "d".repeat(64)),
            snapshot.clone(),
        );
        crate::v2::object_record::write_object_record_before_publish(&obj_dir, &record).unwrap();

        let found_record = find_unique_installed_package_baseline(&lpm_root, "record-pkg", "1.2.3")
            .unwrap()
            .expect("record-backed object without .integrity marker must be discovered");
        assert_eq!(found_record.integrity, sri_record);
        assert_eq!(found_record.pristine_dir, obj_dir);

        // 2. Adopted object with NO `objects/<sri>/` directory — only metadata record
        //    pointing to `links/<graph-key>/node_modules/<pkg>`.
        let sri_adopted = crate::compute_sri_hash(b"adopted-pkg-tarball-bytes");
        let adopted_key = crate::v2::GraphKey::derive(&crate::v2::GraphKeyInputs::new(
            "adopted-pkg",
            "2.0.0",
            crate::v2::PlatformTuple::new("darwin", "arm64", None),
            crate::v2::LinkerModeTag::Isolated,
        ));
        let adopted_obj_dir = store.paths().object_dir(&sri_adopted).unwrap();
        write_object(
            &store,
            &sri_adopted,
            &[(
                "package.json",
                b"{\"name\":\"adopted-pkg\",\"version\":\"2.0.0\"}",
            )],
        );
        let link_result = store
            .populate_link_entry(LinkEntryRequest {
                graph_key: std::sync::Arc::new(adopted_key.clone()),
                source_sri: sri_adopted.clone(),
                object_dir: adopted_obj_dir.clone(),
                deps: vec![],
                platform: std::sync::Arc::new(sample_meta_platform()),
            })
            .unwrap();
        let adopted_dir = link_result.link_dir.join("node_modules/adopted-pkg");
        let adopted_rel = format!("links/{}/node_modules/adopted-pkg", adopted_key.dir_name());
        std::fs::remove_dir_all(&adopted_obj_dir).unwrap();
        let mut adopted_record = crate::v2::object_record::ObjectRecord::new(
            &sri_adopted,
            format!("sha256-{}", "e".repeat(64)),
            snapshot,
        );
        adopted_record.adopted_link_pkg_dir = Some(adopted_rel);
        crate::v2::object_record::replace_object_record(&adopted_obj_dir, &adopted_record).unwrap();

        let found_adopted =
            find_unique_installed_package_baseline(&lpm_root, "adopted-pkg", "2.0.0")
                .unwrap()
                .expect("adopted object must be discovered from object metadata record");
        assert_eq!(found_adopted.integrity, sri_adopted);
        assert_eq!(found_adopted.pristine_dir, adopted_dir);
    }

    #[cfg(unix)]
    #[test]
    fn for_project_reaches_transitive_dependencies_under_8_hex_schema_8() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaDep, LinkMetaPlatform};
        use lpm_common::Timestamp;

        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);
        let project_dir = dir.path().join("project");
        let project_nm = project_dir.join("node_modules");
        let project_vstore = project_nm.join(".lpm");
        std::fs::create_dir_all(&project_vstore).unwrap();
        std::fs::write(project_vstore.join(".manifest.json"), "{}").unwrap();

        let platform = crate::v2::PlatformTuple::current();
        let esbuild_sri = synthetic_sri(b"baseline_index/schema8/esbuild");
        let esbuild_obj = write_object(
            &store,
            &esbuild_sri,
            &[(
                "package.json",
                b"{\"name\":\"esbuild\",\"version\":\"0.24.0\",\"scripts\":{\"postinstall\":\"node install.js\"}}",
            )],
        );
        let esbuild_key = crate::v2::GraphKey::derive(&crate::v2::GraphKeyInputs::new(
            "esbuild",
            "0.24.0",
            platform.clone(),
            crate::v2::LinkerModeTag::Hoisted,
        ));
        assert_eq!(
            esbuild_key.short_hex().len(),
            crate::v2::GraphKey::SHORT_HEX_LEN
        );
        let esbuild_entry = project_vstore.join(esbuild_key.dir_name());
        let esbuild_pkg = esbuild_entry.join("node_modules").join("esbuild");
        std::fs::create_dir_all(&esbuild_pkg).unwrap();
        std::fs::write(
            esbuild_pkg.join("package.json"),
            r#"{"name":"esbuild","version":"0.24.0","scripts":{"postinstall":"node install.js"}}"#,
        )
        .unwrap();
        let meta_platform = std::sync::Arc::new(LinkMetaPlatform {
            os: platform.os.clone(),
            cpu: platform.cpu.clone(),
            libc: platform.libc.clone(),
        });
        LinkMeta {
            schema: 2,
            graph_key: esbuild_key.dir_name().to_owned(),
            graph_key_digest_hex: esbuild_key.digest_hex(),
            name: "esbuild".into(),
            version: "0.24.0".into(),
            source_sri: esbuild_sri.clone(),
            object_path: esbuild_obj
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![],
            platform: std::sync::Arc::clone(&meta_platform),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&esbuild_entry)
        .unwrap();

        let vite_sri = synthetic_sri(b"baseline_index/schema8/vite");
        let vite_obj = write_object(
            &store,
            &vite_sri,
            &[(
                "package.json",
                b"{\"name\":\"vite\",\"version\":\"5.4.11\",\"dependencies\":{\"esbuild\":\"0.24.0\"}}",
            )],
        );
        let vite_key = crate::v2::GraphKey::derive(&crate::v2::GraphKeyInputs::new(
            "vite",
            "5.4.11",
            platform,
            crate::v2::LinkerModeTag::Hoisted,
        ));
        let vite_entry = project_vstore.join(vite_key.dir_name());
        let vite_pkg = vite_entry.join("node_modules").join("vite");
        std::fs::create_dir_all(&vite_pkg).unwrap();
        std::fs::write(
            vite_pkg.join("package.json"),
            r#"{"name":"vite","version":"5.4.11","dependencies":{"esbuild":"0.24.0"}}"#,
        )
        .unwrap();
        LinkMeta {
            schema: 2,
            graph_key: vite_key.dir_name().to_owned(),
            graph_key_digest_hex: vite_key.digest_hex(),
            name: "vite".into(),
            version: "5.4.11".into(),
            source_sri: vite_sri,
            object_path: vite_obj
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![LinkMetaDep {
                local: "esbuild".into(),
                target_name: "esbuild".into(),
                target_version: "0.24.0".into(),
                target_graph_key: esbuild_key.digest_hex(),
            }],
            platform: meta_platform,
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&vite_entry)
        .unwrap();

        std::os::unix::fs::symlink(
            format!(".lpm/{}/node_modules/vite", vite_key.dir_name()),
            project_nm.join("vite"),
        )
        .unwrap();

        let index = V2BaselineIndex::for_project(&project_dir, &lpm_root);
        let found = index
            .lookup("esbuild", "0.24.0")
            .expect("schema-8 transitive esbuild must be discovered from vite's LinkMeta.deps");
        assert_eq!(found.integrity, esbuild_sri);
    }

    #[cfg(unix)]
    #[test]
    fn for_project_ignores_colliding_8_hex_entry_and_resolves_matching_legacy_16_hex_dep() {
        use crate::v2::link_meta::{LinkMeta, LinkMetaDep, LinkMetaPlatform};
        use lpm_common::Timestamp;

        let dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&lpm_root);
        let project_dir = dir.path().join("project");
        let project_nm = project_dir.join("node_modules");
        let project_vstore = project_nm.join(".lpm");
        std::fs::create_dir_all(&project_vstore).unwrap();
        std::fs::write(project_vstore.join(".manifest.json"), "{}").unwrap();

        let platform = crate::v2::PlatformTuple::current();
        let meta_platform = std::sync::Arc::new(LinkMetaPlatform {
            os: platform.os.clone(),
            cpu: platform.cpu.clone(),
            libc: platform.libc.clone(),
        });

        let true_digest =
            "deadbeef11111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let colliding_digest =
            "deadbeef22222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();

        let true_sri = synthetic_sri(b"baseline_index/collide/true-dep");
        let true_obj = write_object(
            &store,
            &true_sri,
            &[("package.json", b"{\"name\":\"dep\",\"version\":\"1.0.0\"}")],
        );
        let wrong_sri = synthetic_sri(b"baseline_index/collide/wrong-dep");
        let wrong_obj = write_object(
            &store,
            &wrong_sri,
            &[("package.json", b"{\"name\":\"dep\",\"version\":\"1.0.0\"}")],
        );

        // Colliding 8-hex entry has a different full digest.
        let wrong_dir = project_vstore.join("dep@1.0.0+deadbeef");
        std::fs::create_dir_all(wrong_dir.join("node_modules/dep")).unwrap();
        LinkMeta {
            schema: 2,
            graph_key: "dep@1.0.0+deadbeef".into(),
            graph_key_digest_hex: colliding_digest,
            name: "dep".into(),
            version: "1.0.0".into(),
            source_sri: wrong_sri,
            object_path: wrong_obj
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![],
            platform: std::sync::Arc::clone(&meta_platform),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&wrong_dir)
        .unwrap();

        // Matching legacy 16-hex entry has the expected full digest.
        let true_dir = project_vstore.join("dep@1.0.0+deadbeef11111111");
        std::fs::create_dir_all(true_dir.join("node_modules/dep")).unwrap();
        LinkMeta {
            schema: 2,
            graph_key: "dep@1.0.0+deadbeef11111111".into(),
            graph_key_digest_hex: true_digest.clone(),
            name: "dep".into(),
            version: "1.0.0".into(),
            source_sri: true_sri.clone(),
            object_path: true_obj
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![],
            platform: std::sync::Arc::clone(&meta_platform),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&true_dir)
        .unwrap();

        // Root 8-hex parent references `true_digest`.
        let root_sri = synthetic_sri(b"baseline_index/collide/root");
        let root_obj = write_object(
            &store,
            &root_sri,
            &[("package.json", b"{\"name\":\"root\",\"version\":\"1.0.0\"}")],
        );
        let root_key = crate::v2::GraphKey::derive(&crate::v2::GraphKeyInputs::new(
            "root",
            "1.0.0",
            platform,
            crate::v2::LinkerModeTag::Hoisted,
        ));
        let root_entry = project_vstore.join(root_key.dir_name());
        std::fs::create_dir_all(root_entry.join("node_modules/root")).unwrap();
        LinkMeta {
            schema: 2,
            graph_key: root_key.dir_name().to_owned(),
            graph_key_digest_hex: root_key.digest_hex(),
            name: "root".into(),
            version: "1.0.0".into(),
            source_sri: root_sri,
            object_path: root_obj
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![LinkMetaDep {
                local: "dep".into(),
                target_name: "dep".into(),
                target_version: "1.0.0".into(),
                target_graph_key: true_digest,
            }],
            platform: meta_platform,
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&root_entry)
        .unwrap();
        std::os::unix::fs::symlink(
            format!(".lpm/{}/node_modules/root", root_key.dir_name()),
            project_nm.join("root"),
        )
        .unwrap();

        // Verify both traversal orders when a project reaches BOTH the legacy
        // 16-hex entry and the colliding 8-hex entry (neither probe may poison
        // `visited` for the other).
        let index = V2BaselineIndex::for_project(&project_dir, &lpm_root);
        let found = index
            .lookup("dep", "1.0.0")
            .expect("matching legacy 16-hex dep must be discovered past colliding 8-hex entry");
        assert_eq!(
            found.integrity, true_sri,
            "baseline must select the entry matching dep.target_graph_key, not the colliding 8-hex entry"
        );

        let root_b_sri = synthetic_sri(b"baseline_index/collide/root-b");
        let root_b_obj = write_object(
            &store,
            &root_b_sri,
            &[(
                "package.json",
                b"{\"name\":\"root-b\",\"version\":\"1.0.0\"}",
            )],
        );
        let root_b_key = crate::v2::GraphKey::derive(&crate::v2::GraphKeyInputs::new(
            "root-b",
            "1.0.0",
            crate::v2::PlatformTuple::current(),
            crate::v2::LinkerModeTag::Hoisted,
        ));
        let root_b_entry = project_vstore.join(root_b_key.dir_name());
        std::fs::create_dir_all(root_b_entry.join("node_modules/root-b")).unwrap();
        LinkMeta {
            schema: 2,
            graph_key: root_b_key.dir_name().to_owned(),
            graph_key_digest_hex: root_b_key.digest_hex(),
            name: "root-b".into(),
            version: "1.0.0".into(),
            source_sri: root_b_sri,
            object_path: root_b_obj
                .strip_prefix(store.paths().root())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            tree_digest: None,
            linked_directory: false,
            unshared: false,
            deps: vec![LinkMetaDep {
                local: "dep".into(),
                target_name: "dep".into(),
                target_version: "1.0.0".into(),
                target_graph_key:
                    "deadbeef22222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            }],
            platform: std::sync::Arc::new(LinkMetaPlatform {
                os: crate::v2::PlatformTuple::current().os,
                cpu: crate::v2::PlatformTuple::current().cpu,
                libc: crate::v2::PlatformTuple::current().libc,
            }),
            created_at: Timestamp::now(),
            last_referenced_at: Timestamp::now(),
            tree_snapshot: None,
        }
        .write_to(&root_b_entry)
        .unwrap();
        std::os::unix::fs::symlink(
            format!(".lpm/{}/node_modules/root-b", root_b_key.dir_name()),
            project_nm.join("root-b"),
        )
        .unwrap();

        let both_index = V2BaselineIndex::for_project(&project_dir, &lpm_root);
        assert!(
            both_index
                .lookup_by_graph_digest(
                    "deadbeef11111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                )
                .is_some(),
            "legacy 16-hex entry must be discovered when both colliding entries are reachable"
        );
        assert!(
            both_index
                .lookup_by_graph_digest(
                    "deadbeef22222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                )
                .is_some(),
            "colliding 8-hex entry must also be discovered regardless of BFS order"
        );
    }
}
