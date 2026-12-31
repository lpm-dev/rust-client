use super::*;
use lpm_linker::{LinkResult, MaterializedPackage};

pub(super) fn applied_patch_to_state_hit(
    a: &patch_engine::AppliedPatch,
    project_dir: &Path,
) -> patch_state::AppliedPatchHit {
    patch_state::AppliedPatchHit {
        raw_key: a.selector.clone(),
        name: a.name.clone(),
        version: a.version.clone(),
        patch_path: a
            .patch_path
            .strip_prefix(project_dir)
            .unwrap_or(&a.patch_path)
            .to_string_lossy()
            .to_string(),
        original_integrity: Some(a.original_integrity.clone()),
        locations: a
            .locations_patched
            .iter()
            .map(|p| {
                p.strip_prefix(project_dir)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .to_string()
            })
            .collect(),
        files_modified: a.files_modified,
        files_added: a.files_added,
        files_deleted: a.files_deleted,
        output_digests: a.output_digests.clone(),
    }
}

/// Persist
/// `.lpm/patch-state.json` with the right `applied` trace for the
/// install run. Three cases:
///
/// 1. **Work happened this run** (any apply result has non-zero file
///    counts) → capture a fresh trace from the run results.
/// 2. **No work happened this run** (idempotent rerun: every file
///    already had the expected post-patch bytes) AND a prior state
///    file exists → preserve the prior state's `applied` list so
///    `lpm graph --why` doesn't go blind. Mirror of /// `OverridesState::capture_preserving_applied`.
/// 3. **No work happened this run AND no prior state** (rare edge:
///    user pre-staged patched bytes manually) → record what we know
///    (the run results, even if all-zero — the next non-idempotent
///    run will fix this).
///
/// Previously: case (2) overwrote the state file with all-zero results,
/// which made the file count visible in `lpm graph --why` decay to
/// zero on every idempotent rerun.
pub(super) fn persist_patch_state(
    project_dir: &Path,
    current_patches: &HashMap<String, PatchedDependencyEntry>,
    prior_patch_state: &Option<patch_state::PatchState>,
    applied_patches: &[patch_engine::AppliedPatch],
) {
    if !current_patches.is_empty() {
        let any_work_done = applied_patches.iter().any(|a| a.touched_anything());
        let applied_hits: Vec<patch_state::AppliedPatchHit> =
            if applied_patches.is_empty() || any_work_done || prior_patch_state.is_none() {
                applied_patches
                    .iter()
                    .map(|a| applied_patch_to_state_hit(a, project_dir))
                    .collect()
            } else {
                // Idempotent rerun: keep prior non-zero file counts only for hits
                // that still matched this install run.
                let prior_by_key: HashMap<(&str, &str, &str), &patch_state::AppliedPatchHit> =
                    prior_patch_state
                        .as_ref()
                        .map(|state| {
                            state
                                .applied
                                .iter()
                                .map(|hit| {
                                    (
                                        (
                                            hit.raw_key.as_str(),
                                            hit.name.as_str(),
                                            hit.version.as_str(),
                                        ),
                                        hit,
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                applied_patches
                    .iter()
                    .map(|a| {
                        let key = (a.selector.as_str(), a.name.as_str(), a.version.as_str());
                        let mut fresh = applied_patch_to_state_hit(a, project_dir);
                        if let Some(prior) = prior_by_key.get(&key) {
                            fresh.files_modified = prior.files_modified;
                            fresh.files_added = prior.files_added;
                            fresh.files_deleted = prior.files_deleted;
                            if fresh.output_digests.is_empty() {
                                fresh.output_digests = prior.output_digests.clone();
                            }
                        }
                        fresh
                    })
                    .collect()
            };
        let state = patch_state::PatchState::capture(applied_hits);
        if let Err(e) = patch_state::write_state(project_dir, &state) {
            tracing::warn!("failed to write patch-state.json: {e}");
        }
    } else if prior_patch_state.is_some()
        && let Err(e) = patch_state::delete_state(project_dir)
    {
        tracing::warn!("failed to delete stale patch-state.json: {e}");
    }
}

/// Build the JSON
/// `applied_patches` array shape from a slice of engine results.
/// Filtering to `touched_anything()` is done by the caller — this
/// helper formats whatever it's given.
pub(super) fn applied_patches_to_json(
    applied_patches: &[&patch_engine::AppliedPatch],
    project_dir: &Path,
) -> serde_json::Value {
    serde_json::Value::Array(
        applied_patches
            .iter()
            .map(|a| {
                serde_json::json!({
                    "selector": a.selector,
                    "name": a.name,
                    "version": a.version,
                    "patch_path": a
                        .patch_path
                        .strip_prefix(project_dir)
                        .unwrap_or(&a.patch_path)
                        .to_string_lossy(),
                    "original_integrity": a.original_integrity,
                    "locations_patched": a
                        .locations_patched
                        .iter()
                        .map(|p| {
                            p.strip_prefix(project_dir)
                                .unwrap_or(p)
                                .to_string_lossy()
                                .to_string()
                        })
                        .collect::<Vec<_>>(),
                    "files_modified": a.files_modified,
                    "files_added": a.files_added,
                    "files_deleted": a.files_deleted,
                })
            })
            .collect(),
    )
}

/// Emit a fingerprint field for JSON output.
///
/// Empty feature sets are represented as `null` instead of the SHA-256
/// of empty input so consumers don't need to recognize a sentinel hash
/// to distinguish "no entries" from "some concrete set".
pub(super) fn fingerprint_json_value(
    count: usize,
    fingerprint: impl Into<String>,
) -> serde_json::Value {
    if count == 0 {
        serde_json::Value::Null
    } else {
        serde_json::json!(fingerprint.into())
    }
}

///
///
/// Run unconditionally after the linker (and the workspace-member
/// linker pass). For each entry in `lpm.patchedDependencies`, find every
/// physical destination of the target package via `link_result.materialized`
/// and apply the patch there. Drift, fuzzy hunks, missing files, and
/// internal-file modification attempts are all hard install errors.
///
/// compute the
/// per-target patch fingerprint map that the link pipeline folds into
/// each `LinkTarget.patch_fingerprint` (and downstream into v2's
/// [`lpm_store::v2::GraphKeyInputs::patch_fingerprint`]).
///
/// Without this, two projects with the same dep graph share a single
/// `<store>/v2/links/<key>/...` materialization, and project A's
/// `apply_patch` mutation propagates into project B's view via the
/// shared link entry. The fix is to fold patch identity into the
/// graph key so a patched install lands in its own dir.
///
/// **Hash inputs:** `sha256(validatedPatchSha256 || 0x00 || originalIntegrity || 0x01)`,
/// encoded in full hex and prefixed `p-`. Content-derived so:
/// - Two projects applying the **same** patch text against the same
///   pinned baseline collide on the same fingerprint and share a
///   single link entry (the cheap, correct case).
/// - Any edit to the patch text — or rotation of `originalIntegrity` —
///   splits into a fresh entry. Old patched bytes never leak forward.
///
/// **Hot-path cost:** zero allocation when `patches.is_empty()`. One
/// `read` + one `Sha256::finalize` per declared patch otherwise.
/// Surfacing missing-file errors here (rather than deferring to the
/// later `apply_patches_for_install`) keeps the install trace pointed
/// at the right cause when a patch file goes missing.
fn parse_sorted_patch_entries(
    patches: &HashMap<String, PatchedDependencyEntry>,
) -> Result<
    Vec<(
        String,
        patch_engine::ParsedPatchKey,
        &PatchedDependencyEntry,
    )>,
    LpmError,
> {
    let mut sorted_keys: Vec<&String> = patches.keys().collect();
    sorted_keys.sort();
    let mut parsed_entries = Vec::with_capacity(sorted_keys.len());
    for key in sorted_keys {
        let entry = &patches[key];
        let parsed = patch_engine::validate_patch_entry(key, entry)?;
        parsed_entries.push((key.clone(), parsed, entry));
    }
    Ok(parsed_entries)
}

fn resolve_patch_entry<'a>(
    patch_index: &patch_engine::PatchIndex<'a, &'a PatchedDependencyEntry>,
    name: &str,
    version: &str,
    dedupe_identical_range_overlap: bool,
    patch_records: Option<&lpm_lockfile::LockfilePatches>,
) -> Result<
    Option<(
        &'a str,
        &'a patch_engine::ParsedPatchKey,
        &'a &'a PatchedDependencyEntry,
    )>,
    LpmError,
> {
    patch_index.resolve_with_overlap_dedup(name, version, |k1, e1, k2, e2| {
        if !dedupe_identical_range_overlap {
            return false;
        }
        if let Some(records) = patch_records
            && let (Some(r1), Some(r2)) = (records.get(k1), records.get(k2))
        {
            return r1.sha256 == r2.sha256;
        }
        e1.path == e2.path
    })
}

pub(super) fn compute_patch_fingerprints<'a>(
    patches: &HashMap<String, PatchedDependencyEntry>,
    patch_records: &lpm_lockfile::LockfilePatches,
    project_dir: Option<&Path>,
    require_locked_applied: bool,
    dedupe_identical_range_overlap: bool,
    packages: impl IntoIterator<Item = (&'a str, &'a str, Option<&'a str>)>,
) -> Result<HashMap<(String, String), String>, LpmError> {
    use sha2::{Digest, Sha256};

    if patches.is_empty() {
        return Ok(HashMap::new());
    }

    let parsed_entries = parse_sorted_patch_entries(patches)?;
    let patch_index = patch_engine::PatchIndex::build(&parsed_entries);

    // Validate every declared patch record binding (and on-disk checksum when
    // project_dir is provided) before the linker materializes shared v2 entries.
    let patch_ctx = project_dir.map(super::workspace_lockfile::PatchBaseContext::for_project);
    let mut verified_disk_sha256: HashMap<(std::path::PathBuf, &str), String> = HashMap::new();
    for (key, _, entry) in &parsed_entries {
        let record = patch_records.get(key).ok_or_else(|| {
            LpmError::Patch(format!(
                "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
            ))
        })?;
        validate_patch_record_binding(key, entry, record)?;
        if let Some(ctx) = patch_ctx.as_ref() {
            let base_dir = ctx.patch_base_dir(key);
            let cache_key = (base_dir.to_path_buf(), entry.path.as_str());
            let actual_sha256 = match verified_disk_sha256.get(&cache_key) {
                Some(sha256) => sha256.as_str(),
                None => {
                    let computed = crate::patch_fs::patch_artifact_sha256(base_dir, &entry.path)?;
                    verified_disk_sha256.insert(cache_key.clone(), computed);
                    verified_disk_sha256[&cache_key].as_str()
                }
            };
            validate_apply_sha256(key, entry, actual_sha256, record)?;
        }
    }

    let mut out = HashMap::with_capacity(patches.len());
    let mut seen_coords: HashSet<(&str, &str)> = HashSet::new();
    for (name, version, package_integrity) in packages {
        if !patch_index.contains_name(name) || !seen_coords.insert((name, version)) {
            continue;
        }
        let Some((key, parsed_key, entry)) = resolve_patch_entry(
            &patch_index,
            name,
            version,
            dedupe_identical_range_overlap,
            Some(patch_records),
        )?
        else {
            continue;
        };
        let record = &patch_records[key];
        let expected_integrity: Option<&str> = if parsed_key.is_exact() {
            entry.original_integrity.as_deref()
        } else if let Some(locked_applied) = record.applied.get(version) {
            Some(locked_applied.original_integrity.as_str())
        } else if require_locked_applied {
            return Err(LpmError::Patch(format!(
                "range patch {key} has no locked baseline integrity for {name}@{version} in lpm.lock — run `lpm install` to refresh lpm.lock"
            )));
        } else {
            None
        };
        let mut hasher = Sha256::new();
        hasher.update(record.sha256.as_bytes());
        hasher.update(b"\x00");
        if parsed_key.is_exact() {
            if let Some(orig) = &entry.original_integrity {
                hasher.update(orig.as_bytes());
            }
        } else {
            hasher.update(name.as_bytes());
            hasher.update(b"@");
            hasher.update(version.as_bytes());
            hasher.update(b"\x02");
            if let Some(baseline) = expected_integrity.or(package_integrity) {
                hasher.update(baseline.as_bytes());
            }
        }
        hasher.update(b"\x01");
        let digest = hasher.finalize();
        out.insert(
            (name.to_string(), version.to_string()),
            format!("p-{}", hex::encode(digest)),
        );
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct SealedV2PatchCounts {
    counts: HashMap<PathBuf, (usize, usize, usize)>,
    sealed_destinations: HashSet<PathBuf>,
}

impl SealedV2PatchCounts {
    pub(super) fn new() -> Self {
        Self::default()
    }
}

struct MatchedV2Patch {
    key: String,
    is_exact: bool,
    artifact_path: String,
    base_dir: PathBuf,
    expected_integrity: Option<String>,
}

/// Preflighted v2 patch context that validates baselines and dry-runs every
/// matched patch against pristine store objects BEFORE linking, applies patches
/// inside each entry's private staging directory before atomic rename, and
/// heals any reused entry before `link_v2_finalize` touches `node_modules`.
pub(super) struct V2PatchSealer {
    require_locked_applied: bool,
    multi_patch: bool,
    matched_by_coord: HashMap<(String, String), MatchedV2Patch>,
    loaded_artifacts: HashMap<String, crate::patch_fs::PatchArtifact>,
    sealed: SealedV2PatchCounts,
}

impl V2PatchSealer {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare(
        project_dir: &Path,
        patches: &HashMap<String, PatchedDependencyEntry>,
        patch_records: &lpm_lockfile::LockfilePatches,
        require_locked_applied: bool,
        dedupe_identical_range_overlap: bool,
        store_v2: &lpm_store::v2::Store,
        v2_targets: &[lpm_linker::v2::V2Target],
    ) -> Result<Self, LpmError> {
        if patches.is_empty() {
            return Ok(Self {
                require_locked_applied,
                multi_patch: false,
                matched_by_coord: HashMap::new(),
                loaded_artifacts: HashMap::new(),
                sealed: SealedV2PatchCounts::new(),
            });
        }

        let parsed_entries = parse_sorted_patch_entries(patches)?;
        let patch_index = patch_engine::PatchIndex::build(&parsed_entries);

        let mut needed_artifact_paths: HashSet<&str> = HashSet::new();
        let mut planned: Vec<(
            &str,
            &str,
            &str,
            &str,
            &patch_engine::ParsedPatchKey,
            &PatchedDependencyEntry,
        )> = Vec::new();
        let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();

        for target in v2_targets {
            let name = target.target.name.as_str();
            let version = target.target.version.as_str();
            if !patch_index.contains_name(name) {
                continue;
            }
            let Some((key, parsed_key, entry)) = resolve_patch_entry(
                &patch_index,
                name,
                version,
                dedupe_identical_range_overlap,
                Some(patch_records),
            )?
            else {
                continue;
            };
            if !seen.insert((name, version, target.source_sri.as_str())) {
                continue;
            }
            needed_artifact_paths.insert(entry.path.as_str());
            planned.push((
                name,
                version,
                target.source_sri.as_str(),
                key,
                parsed_key,
                entry,
            ));
        }

        if planned.is_empty() {
            return Ok(Self {
                require_locked_applied,
                multi_patch: false,
                matched_by_coord: HashMap::new(),
                loaded_artifacts: HashMap::new(),
                sealed: SealedV2PatchCounts::new(),
            });
        }

        let mut loaded_artifacts: HashMap<String, crate::patch_fs::PatchArtifact> =
            HashMap::with_capacity(needed_artifact_paths.len());
        let patch_ctx = super::workspace_lockfile::PatchBaseContext::for_project(project_dir);
        for (key, _, entry) in &parsed_entries {
            let path_key = entry.path.as_str();
            if !needed_artifact_paths.contains(path_key) {
                continue;
            }
            let record = patch_records.get(key).ok_or_else(|| {
                LpmError::Patch(format!(
                    "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
                ))
            })?;
            let base_dir = patch_ctx.patch_base_dir(key);
            let artifact_key = format!("{}\0{path_key}", base_dir.display());
            if !loaded_artifacts.contains_key(&artifact_key) {
                let artifact = crate::patch_fs::load_patch_artifact(base_dir, path_key)?;
                loaded_artifacts.insert(artifact_key.clone(), artifact);
            }
            let artifact = &loaded_artifacts[&artifact_key];
            validate_apply_artifact_checksum(key, entry, artifact, record)?;
        }

        let multi_patch = planned.len() > 1;
        let mut matched_by_coord = HashMap::with_capacity(planned.len());
        for (name, version, source_sri, key, parsed_key, entry) in planned {
            let record = &patch_records[key];
            let base_dir = patch_ctx.patch_base_dir(key);
            let artifact_key = format!("{}\0{}", base_dir.display(), entry.path);
            let artifact = &loaded_artifacts[&artifact_key];
            let expected_integrity: Option<&str> = if parsed_key.is_exact() {
                entry.original_integrity.as_deref()
            } else if let Some(locked_applied) = record.applied.get(version) {
                Some(locked_applied.original_integrity.as_str())
            } else if require_locked_applied {
                return Err(LpmError::Patch(format!(
                    "range patch {key} has no locked baseline integrity for {name}@{version} in lpm.lock — run `lpm install` to refresh lpm.lock"
                )));
            } else {
                None
            };

            matched_by_coord
                .entry((name.to_string(), version.to_string()))
                .or_insert_with(|| MatchedV2Patch {
                    key: key.to_string(),
                    is_exact: parsed_key.is_exact(),
                    artifact_path: artifact_key.clone(),
                    base_dir: base_dir.to_path_buf(),
                    expected_integrity: expected_integrity.map(str::to_string),
                });

            if let Some(expected) = expected_integrity
                && source_sri != expected
            {
                // A lone exact-pin baseline drift on a mutable install has a
                // distinct source_sri (disjoint v2 GraphKey from any other
                // project's entry) and preserves the existing contract that links
                // the replacement package before rejecting the stale patch.
                if require_locked_applied || multi_patch || !parsed_key.is_exact() {
                    return Err(LpmError::Patch(format!(
                        "patch baseline drift for {key} ({name}@{version}): installed source integrity does not match {expected} — regenerate with `lpm patch {key}`"
                    )));
                }
                continue;
            }

            if let Ok(object_dir) = store_v2.resolved_object_dir(source_sri)
                && object_dir.is_dir()
            {
                let patch_file = base_dir.join(&artifact.relative_path);
                patch_engine::validate_authored_patch(
                    &object_dir,
                    &patch_file,
                    &artifact.bytes,
                    name,
                    version,
                )?;
            }
        }

        Ok(Self {
            require_locked_applied,
            multi_patch,
            matched_by_coord,
            loaded_artifacts,
            sealed: SealedV2PatchCounts::new(),
        })
    }

    /// Apply the matched patch inside a link entry's private staging directory
    /// BEFORE `populate_link_entry` atomically renames it into the shared store.
    /// Any error (including `EFBIG`/`ENOSPC`) aborts staging and leaves any
    /// previously published shared entry untouched.
    pub(super) fn apply_in_staging(
        &self,
        name: &str,
        version: &str,
        source_sri: &str,
        staging_pkg_dir: &Path,
        pristine_object_dir: &Path,
    ) -> Result<Option<(usize, usize, usize)>, LpmError> {
        let Some(matched) = self
            .matched_by_coord
            .get(&(name.to_string(), version.to_string()))
        else {
            return Ok(None);
        };
        let Some(artifact) = self.loaded_artifacts.get(&matched.artifact_path) else {
            return Ok(None);
        };
        if let Some(expected) = matched.expected_integrity.as_deref()
            && source_sri != expected
        {
            if !self.require_locked_applied && !self.multi_patch && matched.is_exact {
                return Ok(None);
            }
            return Err(LpmError::Patch(format!(
                "patch baseline drift for {} ({name}@{version}): installed source integrity does not match {expected} — regenerate with `lpm patch {}`",
                matched.key, matched.key
            )));
        }

        let staging_mat = MaterializedPackage {
            instance_id: None,
            name: name.to_string(),
            version: version.to_string(),
            analysis_source: None,
            destination: staging_pkg_dir.to_path_buf(),
        };
        let baseline = lpm_store::InstalledPackageBaseline {
            pristine_dir: pristine_object_dir.to_path_buf(),
            package_dir: staging_pkg_dir.to_path_buf(),
            integrity: source_sri.to_string(),
            layout: lpm_store::PackageBaselineLayout::V2,
        };
        let patch_file = matched.base_dir.join(&artifact.relative_path);
        let locations = [&staging_mat];
        let applied = patch_engine::apply_patch_bytes_from_baseline(
            &locations,
            &patch_file,
            &artifact.bytes,
            &baseline,
            name,
            version,
        )?;
        Ok(Some((
            applied.files_modified,
            applied.files_added,
            applied.files_deleted,
        )))
    }

    pub(super) fn record_staged_seal(
        &mut self,
        destination: PathBuf,
        counts: (usize, usize, usize),
    ) {
        self.sealed.sealed_destinations.insert(destination.clone());
        if counts != (0, 0, 0) {
            let entry = self.sealed.counts.entry(destination).or_insert((0, 0, 0));
            entry.0 += counts.0;
            entry.1 += counts.1;
            entry.2 += counts.2;
        }
    }

    /// Verify and seal a reused (`fresh == false`) patched v2 link entry before
    /// `link_v2_finalize`.
    ///
    /// Returns `Ok(true)` when the reused entry already matches the patched
    /// bytes (zero in-place file mutations), or `Ok(false)` when repair writes
    /// are needed so the caller can re-stage the entry atomically in private
    /// staging without ever partially mutating the shared destination.
    pub(super) fn seal_reused_location(
        &mut self,
        location: &MaterializedPackage,
        store_v2: &lpm_store::v2::Store,
        lpm_root: &lpm_common::LpmRoot,
    ) -> Result<bool, LpmError> {
        let Some(matched) = self
            .matched_by_coord
            .get(&(location.name.clone(), location.version.clone()))
        else {
            return Ok(true);
        };
        let Some(artifact) = self.loaded_artifacts.get(&matched.artifact_path) else {
            return Ok(true);
        };
        let baseline =
            lpm_store::find_v2_baseline_for_package_dir(&location.destination, lpm_root)
                .ok_or_else(|| {
                    LpmError::Patch(format!(
                        "patch baseline missing for {} ({}@{}): installed package has no store baseline integrity",
                        matched.key, location.name, location.version
                    ))
                })?;
        if let Some(expected) = matched.expected_integrity.as_deref()
            && baseline.integrity != expected
        {
            if !self.require_locked_applied && !self.multi_patch && matched.is_exact {
                return Ok(true);
            }
            return Err(LpmError::Patch(format!(
                "patch baseline drift for {} ({}@{}): installed source integrity does not match {expected} — regenerate with `lpm patch {}`",
                matched.key, location.name, location.version, matched.key
            )));
        }

        let policy = store_v2.object_integrity_policy();
        let link_writes = lpm_store::begin_v2_link_writes_preserving_snapshots(
            [location.destination.as_path()],
            lpm_root,
        )?;
        let patch_file = matched.base_dir.join(&artifact.relative_path);
        let locations = [location];
        let mut needs_atomic_restage = false;
        let apply_result = patch_engine::apply_patch_bytes_from_baseline_with_before_write(
            &locations,
            &patch_file,
            &artifact.bytes,
            &baseline,
            &location.name,
            &location.version,
            || {
                needs_atomic_restage = true;
                Err(LpmError::Patch(
                    "reused patched v2 link entry requires atomic restaging".to_string(),
                ))
            },
        );
        let applied = match apply_result {
            Ok(applied) => applied,
            Err(_) if needs_atomic_restage => {
                drop(link_writes);
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if !link_writes.has_matching_layout_snapshots(policy) {
            link_writes.record_patched_layout_snapshots(policy)?;
        }
        drop(link_writes);
        self.record_staged_seal(
            location.destination.clone(),
            (
                applied.files_modified,
                applied.files_added,
                applied.files_deleted,
            ),
        );
        Ok(true)
    }

    pub(super) fn into_sealed_counts(self) -> SealedV2PatchCounts {
        self.sealed
    }
}

pub(super) fn registered_patch_targets<'a>(
    patches: &HashMap<String, PatchedDependencyEntry>,
    packages: impl Iterator<Item = &'a InstallPackage>,
    patch_records: Option<&lpm_lockfile::LockfilePatches>,
    dedupe_identical_range_overlap: bool,
) -> Result<HashMap<(String, String), Option<String>>, LpmError> {
    if patches.is_empty() {
        return Ok(HashMap::new());
    }
    let parsed_entries = parse_sorted_patch_entries(patches)?;
    let patch_index = patch_engine::PatchIndex::build(&parsed_entries);
    let mut targets = HashMap::with_capacity(patches.len());
    for package in packages {
        if !patch_index.contains_name(&package.name) {
            continue;
        }
        if resolve_patch_entry(
            &patch_index,
            &package.name,
            &package.version,
            dedupe_identical_range_overlap,
            patch_records,
        )?
        .is_some()
        {
            targets
                .entry((package.name.clone(), package.version.clone()))
                .or_insert_with(|| package.integrity.clone());
        }
    }
    Ok(targets)
}

fn unused_patch_error(
    key: &str,
    parsed: &patch_engine::ParsedPatchKey,
    resolved_versions_by_name: &HashMap<&str, std::collections::BTreeSet<&str>>,
) -> LpmError {
    if let Some(versions) = resolved_versions_by_name.get(parsed.name())
        && let Some(new_version) = versions.iter().next()
    {
        return LpmError::NotFound(format!(
            "{key} declared in lpm.patchedDependencies did not match resolved version {name}@{new_version} — re-patch with `lpm patch {name}@{new_version}` or remove the stale registration with `lpm patch-remove {key}`",
            name = parsed.name(),
        ));
    }
    LpmError::NotFound(format!(
        "{key} declared in lpm.patchedDependencies but not present in node_modules — remove the stale registration with `lpm patch-remove {key}`"
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_unused_patches_for_lockfile<'a>(
    patches: &HashMap<String, PatchedDependencyEntry>,
    packages: impl Iterator<Item = &'a InstallPackage>,
    omitted_patch_targets: Option<&HashMap<(String, String), Option<String>>>,
    patch_records: Option<&lpm_lockfile::LockfilePatches>,
    allow_unused_patch_selectors: Option<&HashSet<String>>,
    dedupe_identical_range_overlap: bool,
    allow_unused_patches: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if patches.is_empty() {
        return Ok(());
    }
    let parsed_entries = parse_sorted_patch_entries(patches)?;
    let patch_index = patch_engine::PatchIndex::build(&parsed_entries);
    let mut matched_selectors: HashSet<&str> = HashSet::with_capacity(parsed_entries.len());
    let mut resolved_versions_by_name: HashMap<&str, std::collections::BTreeSet<&str>> =
        HashMap::new();
    for package in packages {
        if !patch_index.contains_name(&package.name) {
            continue;
        }
        resolved_versions_by_name
            .entry(package.name.as_str())
            .or_default()
            .insert(package.version.as_str());
        if let Some((selector, _, _)) = resolve_patch_entry(
            &patch_index,
            &package.name,
            &package.version,
            dedupe_identical_range_overlap,
            patch_records,
        )? {
            matched_selectors.insert(selector);
            if super::workspace_lockfile::is_active_target_root_patch_deferred(selector) {
                super::workspace_lockfile::record_matched_root_patch(selector);
            }
        }
    }
    if let Some(omitted) = omitted_patch_targets {
        for (name, version) in omitted.keys() {
            if !patch_index.contains_name(name) {
                continue;
            }
            resolved_versions_by_name
                .entry(name.as_str())
                .or_default()
                .insert(version.as_str());
            if let Some((selector, _, _)) = resolve_patch_entry(
                &patch_index,
                name,
                version,
                dedupe_identical_range_overlap,
                patch_records,
            )? {
                matched_selectors.insert(selector);
                if super::workspace_lockfile::is_active_target_root_patch_deferred(selector) {
                    super::workspace_lockfile::record_matched_root_patch(selector);
                }
            }
        }
    }
    for (key, parsed, _) in &parsed_entries {
        if matched_selectors.contains(key.as_str()) {
            continue;
        }
        if super::workspace_lockfile::is_active_target_root_patch_deferred(key) {
            continue;
        }
        if allow_unused_patch_selectors.is_some_and(|set| set.contains(key.as_str())) {
            continue;
        }
        if allow_unused_patches {
            if !json_output {
                output::warn(&format!(
                    "unused patch `{key}` declared in lpm.patchedDependencies did not match any installed package (allowed by allowUnusedPatches)"
                ));
            }
        } else {
            return Err(unused_patch_error(key, parsed, &resolved_versions_by_name));
        }
    }
    Ok(())
}

pub(super) fn retain_omitted_patch_targets<'a>(
    targets: &mut HashMap<(String, String), Option<String>>,
    selected: impl Iterator<Item = &'a InstallPackage>,
) {
    if targets.is_empty() {
        return;
    }
    let selected: HashSet<(&str, &str)> = selected
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    targets.retain(|(name, version), _| !selected.contains(&(name.as_str(), version.as_str())));
}

/// Outcome of applying patches during an install run.
#[derive(Debug, Default)]
pub(super) struct ApplyPatchesOutcome {
    pub(super) applied: Vec<patch_engine::AppliedPatch>,
    pub(super) unused: Vec<String>,
}

/// Both online (`run_with_options`) and offline (`run_link_and_finish`)
/// install paths call this exact function — there is no parallel apply
/// logic to keep in sync.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_patches_for_install(
    patches: &HashMap<String, PatchedDependencyEntry>,
    patch_records: &lpm_lockfile::LockfilePatches,
    link_result: &LinkResult,
    pre_sealed_counts: &SealedV2PatchCounts,
    store: &PackageStore,
    project_dir: &Path,
    omitted_targets: &HashMap<(String, String), Option<String>>,
    uses_virtual_store: bool,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    lpm_root: &lpm_common::LpmRoot,
    require_locked_applied: bool,
    allow_unused_patches: bool,
    allow_unused_patch_selectors: Option<&HashSet<String>>,
    dedupe_identical_range_overlap: bool,
    json_output: bool,
) -> Result<ApplyPatchesOutcome, LpmError> {
    if patches.is_empty() {
        return Ok(ApplyPatchesOutcome::default());
    }
    let parsed_entries = parse_sorted_patch_entries(patches)?;
    let patch_index = patch_engine::PatchIndex::build(&parsed_entries);

    // Group materialized locations for patched package names by distinct (name, version).
    let mut by_coords: std::collections::BTreeMap<(&str, &str), Vec<&MaterializedPackage>> =
        std::collections::BTreeMap::new();
    for location in &link_result.materialized {
        if !patch_index.contains_name(&location.name) {
            continue;
        }
        by_coords
            .entry((location.name.as_str(), location.version.as_str()))
            .or_default()
            .push(location);
    }

    let mut matched_selectors: HashSet<&str> = HashSet::with_capacity(parsed_entries.len());
    for (name, version) in omitted_targets.keys() {
        if let Some((key, _, _)) = resolve_patch_entry(
            &patch_index,
            name,
            version,
            dedupe_identical_range_overlap,
            Some(patch_records),
        )? {
            matched_selectors.insert(key);
        }
    }

    struct PlannedPatchApply<'a> {
        name: &'a str,
        version: &'a str,
        locations: &'a [&'a MaterializedPackage],
        key: &'a str,
        parsed_key: &'a patch_engine::ParsedPatchKey,
        entry: &'a PatchedDependencyEntry,
    }
    let mut apply_plan: Vec<PlannedPatchApply<'_>> = Vec::new();
    let mut needed_artifact_paths: HashSet<&str> = HashSet::new();
    for ((name, version), locations) in &by_coords {
        let Some((key, parsed_key, entry)) = resolve_patch_entry(
            &patch_index,
            name,
            version,
            dedupe_identical_range_overlap,
            Some(patch_records),
        )?
        else {
            continue;
        };
        matched_selectors.insert(key);
        needed_artifact_paths.insert(entry.path.as_str());
        apply_plan.push(PlannedPatchApply {
            name,
            version,
            locations: locations.as_slice(),
            key,
            parsed_key,
            entry,
        });
    }

    // Validate every declared patch artifact (path safety + SHA-256), even when
    // unused or omitted. Deduplicate by path and stream-hash unused files so
    // unused selectors cannot multiply memory usage.
    let patch_ctx = super::workspace_lockfile::PatchBaseContext::for_project(project_dir);
    let mut loaded_artifacts: HashMap<(std::path::PathBuf, &str), crate::patch_fs::PatchArtifact> =
        HashMap::with_capacity(needed_artifact_paths.len());
    let mut verified_unused_sha256: HashMap<(std::path::PathBuf, &str), String> = HashMap::new();
    for (key, _, entry) in &parsed_entries {
        let record = patch_records.get(key).ok_or_else(|| {
            LpmError::Patch(format!(
                "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
            ))
        })?;
        let base_dir = patch_ctx.patch_base_dir(key);
        let path_key = entry.path.as_str();
        let cache_key = (base_dir.to_path_buf(), path_key);
        if needed_artifact_paths.contains(path_key) {
            if !loaded_artifacts.contains_key(&cache_key) {
                let artifact = crate::patch_fs::load_patch_artifact(base_dir, path_key)?;
                loaded_artifacts.insert(cache_key.clone(), artifact);
            }
            let artifact = &loaded_artifacts[&cache_key];
            validate_apply_artifact_checksum(key, entry, artifact, record)?;
        } else {
            let actual_sha256 = match verified_unused_sha256.get(&cache_key) {
                Some(sha256) => sha256.as_str(),
                None => {
                    let computed = crate::patch_fs::patch_artifact_sha256(base_dir, path_key)?;
                    verified_unused_sha256.insert(cache_key.clone(), computed);
                    verified_unused_sha256[&cache_key].as_str()
                }
            };
            validate_apply_sha256(key, entry, actual_sha256, record)?;
        }
    }

    // Build the flat-hoisted baseline index ONCE per install run using the
    // explicit `project_dir` (never walking ancestors inside `node_modules/`
    // and never re-parsing `.lpm/hoisted-v2.json` per package copy).
    let flat_baseline_index =
        if uses_virtual_store && lpm_linker::v2::hoisted_v2_manifest_path(project_dir).is_file() {
            let idx = lpm_store::V2BaselineIndex::for_project(project_dir, lpm_root);
            idx.is_flat_hoisted().then_some(idx)
        } else {
            None
        };

    let mut results = Vec::with_capacity(apply_plan.len());
    for PlannedPatchApply {
        name,
        version,
        locations,
        key,
        parsed_key,
        entry,
    } in apply_plan
    {
        let record = &patch_records[key];
        let base_dir = patch_ctx.patch_base_dir(key);
        let artifact = &loaded_artifacts[&(base_dir.to_path_buf(), entry.path.as_str())];
        let expected_integrity: Option<&str> = if parsed_key.is_exact() {
            entry.original_integrity.as_deref()
        } else if let Some(locked_applied) = record.applied.get(version) {
            Some(locked_applied.original_integrity.as_str())
        } else if require_locked_applied {
            return Err(LpmError::Patch(format!(
                "range patch {key} has no locked baseline integrity for {name}@{version} in lpm.lock — run `lpm install` to refresh lpm.lock"
            )));
        } else {
            None
        };

        let drift = |expected: &str| {
            LpmError::Patch(format!(
                "patch baseline drift for {key} ({name}@{version}): installed source integrity does not match {expected} — regenerate with `lpm patch {key}`"
            ))
        };
        let missing_baseline = || {
            LpmError::Patch(format!(
                "patch baseline missing for {key} ({name}@{version}): installed package has no store baseline integrity"
            ))
        };

        let baseline = if uses_virtual_store {
            let mut resolved: Option<lpm_store::InstalledPackageBaseline> = None;
            for location in locations {
                let candidate = flat_baseline_index
                    .as_ref()
                    .and_then(|idx| {
                        idx.lookup_by_package_dir(&location.destination)
                            .or_else(|| {
                                location
                                    .destination
                                    .canonicalize()
                                    .ok()
                                    .and_then(|c| idx.lookup_by_package_dir(&c))
                            })
                            .cloned()
                    })
                    .or_else(|| {
                        lpm_store::find_v2_baseline_for_package_dir(&location.destination, lpm_root)
                    })
                    .ok_or_else(missing_baseline)?;
                if let Some(expected) = expected_integrity
                    && candidate.integrity != expected
                {
                    return Err(drift(expected));
                }
                if let Some(prev) = &resolved
                    && prev.integrity != candidate.integrity
                {
                    return Err(drift(&prev.integrity));
                }
                resolved = Some(candidate);
            }
            resolved.ok_or_else(missing_baseline)?
        } else {
            let package_dir = store.package_dir(name, version);
            let integrity =
                lpm_store::read_stored_integrity(&package_dir).ok_or_else(missing_baseline)?;
            if let Some(expected) = expected_integrity
                && integrity != expected
            {
                return Err(drift(expected));
            }
            for location in locations {
                if lpm_store::read_stored_integrity(&location.destination).as_deref()
                    != Some(integrity.as_str())
                {
                    return Err(drift(&integrity));
                }
            }
            lpm_store::InstalledPackageBaseline {
                pristine_dir: package_dir.clone(),
                package_dir,
                integrity,
                layout: lpm_store::PackageBaselineLayout::V1,
            }
        };

        // Skip redundant lock/re-parse/re-apply for virtual-store destinations
        // that were already atomically patched and snapshotted before finalize.
        let unsealed_locations: Vec<&MaterializedPackage> =
            if uses_virtual_store && !pre_sealed_counts.sealed_destinations.is_empty() {
                locations
                    .iter()
                    .copied()
                    .filter(|loc| {
                        !pre_sealed_counts
                            .sealed_destinations
                            .contains(&loc.destination)
                    })
                    .collect()
            } else {
                locations.to_vec()
            };

        let patch_file = base_dir.join(&artifact.relative_path);
        let mut applied = if unsealed_locations.is_empty() {
            let output_digests = patch_engine::expected_patch_output_digests(
                &baseline.pristine_dir,
                &patch_file,
                &artifact.bytes,
                name,
                version,
            )
            .unwrap_or_default();
            patch_engine::AppliedPatch {
                selector: key.to_string(),
                name: name.to_string(),
                version: version.to_string(),
                patch_path: patch_file,
                original_integrity: baseline.integrity.clone(),
                locations_patched: locations.iter().map(|l| l.destination.clone()).collect(),
                files_modified: 0,
                files_added: 0,
                files_deleted: 0,
                output_digests,
            }
        } else {
            // Hold per-link write locks across the v2 patch application so
            // concurrent installs targeting the same shared link entry serialize
            // their mutations. Flat-hoisted copies live inside the project
            // (already guarded by the project install lock) and have no
            // virtual-store `.lpm-link-meta.json` sidecars; ensure they are
            // owner-writable before patching.
            let is_flat_hoisted_baseline =
                baseline.layout == lpm_store::PackageBaselineLayout::HoistedV2;
            #[cfg(all(unix, not(target_os = "linux")))]
            if is_flat_hoisted_baseline {
                for loc in &unsealed_locations {
                    lpm_store::v2::ensure_tree_regular_files_owner_writable(&loc.destination)?;
                }
            }
            let link_writes = if uses_virtual_store && !is_flat_hoisted_baseline {
                Some(lpm_store::begin_v2_link_writes_preserving_snapshots(
                    unsealed_locations
                        .iter()
                        .map(|location| location.destination.as_path()),
                    lpm_root,
                )?)
            } else {
                None
            };
            let mut result = patch_engine::apply_patch_bytes_from_baseline_with_before_write(
                &unsealed_locations,
                &patch_file,
                &artifact.bytes,
                &baseline,
                name,
                version,
                || {
                    if let Some(writes) = &link_writes {
                        writes.invalidate_snapshots()?;
                    }
                    Ok(())
                },
            )?;
            result.selector = key.to_string();
            result.locations_patched = locations.iter().map(|l| l.destination.clone()).collect();
            if let Some(writes) = link_writes {
                if result.touched_anything()
                    || !writes.has_matching_layout_snapshots(object_integrity_policy)
                {
                    writes.record_patched_layout_snapshots(object_integrity_policy)?;
                }
                drop(writes);
            }
            result
        };
        if !pre_sealed_counts.counts.is_empty() {
            let mut counted_destinations: HashSet<&Path> = HashSet::new();
            for location in locations {
                if counted_destinations.insert(location.destination.as_path())
                    && let Some(&(modified, added, deleted)) =
                        pre_sealed_counts.counts.get(&location.destination)
                {
                    applied.files_modified += modified;
                    applied.files_added += added;
                    applied.files_deleted += deleted;
                }
            }
        }
        tracing::debug!(
            "patch applied: {key} ({name}@{version}) to {} locations",
            applied.locations_patched.len()
        );
        results.push(applied);
    }

    let mut installed_versions_by_name: HashMap<&str, std::collections::BTreeSet<&str>> =
        HashMap::new();
    for location in &link_result.materialized {
        if patch_index.contains_name(&location.name) {
            installed_versions_by_name
                .entry(location.name.as_str())
                .or_default()
                .insert(location.version.as_str());
        }
    }
    for (name, version) in omitted_targets.keys() {
        if patch_index.contains_name(name) {
            installed_versions_by_name
                .entry(name.as_str())
                .or_default()
                .insert(version.as_str());
        }
    }
    let mut unused = Vec::new();
    for (key, parsed, _) in &parsed_entries {
        if matched_selectors.contains(key.as_str()) {
            if patch_ctx.is_deferred(key) {
                super::workspace_lockfile::record_matched_root_patch(key);
            }
            continue;
        }
        if patch_ctx.is_deferred(key) {
            continue;
        }
        if allow_unused_patch_selectors.is_some_and(|set| set.contains(key.as_str())) {
            unused.push(key.clone());
            continue;
        }
        if allow_unused_patches {
            if !json_output {
                output::warn(&format!(
                    "unused patch `{key}` declared in lpm.patchedDependencies did not match any installed package (allowed by allowUnusedPatches)"
                ));
            }
            unused.push(key.clone());
        } else {
            return Err(unused_patch_error(key, parsed, &installed_versions_by_name));
        }
    }

    Ok(ApplyPatchesOutcome {
        applied: results,
        unused,
    })
}

/// Update `applied.<ver>.original-integrity` on range and unversioned lockfile
/// patch records from the actual baselines applied during this install (plus
/// omitted dev/optional targets present in the full lockfile graph).
pub(super) fn record_applied_range_patch_integrities(
    patch_records: &mut lpm_lockfile::LockfilePatches,
    applied: &[patch_engine::AppliedPatch],
    omitted_targets: &HashMap<(String, String), Option<String>>,
    dedupe_identical_overlapping_range_patches: bool,
) {
    let parsed_records: Vec<(String, patch_engine::ParsedPatchKey, String)> = patch_records
        .iter()
        .filter_map(|(selector, record)| {
            patch_engine::parse_persisted_patch_key(selector)
                .ok()
                .map(|parsed| (selector.clone(), parsed, record.sha256.clone()))
        })
        .collect();
    let patch_index = patch_engine::PatchIndex::build(&parsed_records);

    let mut omitted_by_selector: HashMap<String, Vec<(String, Option<String>)>> = HashMap::new();
    for ((name, version), integrity) in omitted_targets {
        let resolved = if dedupe_identical_overlapping_range_patches {
            patch_index.resolve_with_overlap_dedup(name, version, |_, left, _, right| left == right)
        } else {
            patch_index.resolve(name, version)
        };
        if let Ok(Some((selector, parsed, _))) = resolved
            && !parsed.is_exact()
        {
            omitted_by_selector
                .entry(selector.to_string())
                .or_default()
                .push((version.clone(), integrity.clone()));
        }
    }

    for (selector, record) in patch_records.iter_mut() {
        if record.original_integrity.is_some() {
            record.applied.clear();
            continue;
        }
        let mut next_applied = std::collections::BTreeMap::new();
        // Retain or seed locked applied entries for dev/optional targets omitted by `--omit`.
        if let Some(omitted_versions) = omitted_by_selector.get(selector) {
            for (version, locked_integrity) in omitted_versions {
                if let Some(existing) = record.applied.get(version) {
                    next_applied.insert(version.clone(), existing.clone());
                } else if let Some(integrity) = locked_integrity.as_deref()
                    && !integrity.is_empty()
                {
                    next_applied.insert(
                        version.clone(),
                        lpm_lockfile::LockfilePatchApplied {
                            original_integrity: integrity.to_string(),
                        },
                    );
                }
            }
        }
        for hit in applied {
            if hit.selector == *selector {
                next_applied.insert(
                    hit.version.clone(),
                    lpm_lockfile::LockfilePatchApplied {
                        original_integrity: hit.original_integrity.clone(),
                    },
                );
            }
        }
        record.applied = next_applied;
    }
}

fn validate_apply_artifact_checksum(
    key: &str,
    entry: &PatchedDependencyEntry,
    artifact: &crate::patch_fs::PatchArtifact,
    record: &lpm_lockfile::LockfilePatch,
) -> Result<(), LpmError> {
    validate_apply_sha256(key, entry, &artifact.sha256, record)
}

fn validate_apply_sha256(
    key: &str,
    entry: &PatchedDependencyEntry,
    actual_sha256: &str,
    record: &lpm_lockfile::LockfilePatch,
) -> Result<(), LpmError> {
    validate_patch_record_binding(key, entry, record)?;
    if actual_sha256 == record.sha256 {
        return Ok(());
    }
    Err(LpmError::Patch(format!(
        "patch file {} changed after validation; expected {}, found {}",
        entry.path, record.sha256, actual_sha256
    )))
}

fn validate_patch_record_binding(
    key: &str,
    entry: &PatchedDependencyEntry,
    record: &lpm_lockfile::LockfilePatch,
) -> Result<(), LpmError> {
    if record.path == entry.path && record.original_integrity == entry.original_integrity {
        return Ok(());
    }
    Err(LpmError::Patch(format!(
        "patch checksum record for {key} does not match package.json; re-run `lpm install` to refresh lpm.lock"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn patch_entry(path: &str) -> PatchedDependencyEntry {
        PatchedDependencyEntry {
            path: path.to_string(),
            original_integrity: Some("sha512-baseline".to_string()),
        }
    }

    #[test]
    fn compute_patch_fingerprint_retains_full_sha256_digest() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("patches")).unwrap();
        let bytes = b"patch bytes";
        std::fs::write(project.path().join("patches/pkg.patch"), bytes).unwrap();
        let entry = patch_entry("patches/pkg.patch");
        let patches = HashMap::from([("pkg@1.0.0".to_string(), entry.clone())]);
        let mut hasher = Sha256::new();
        let patch_sha256 = crate::patch_fs::sha256_bytes(bytes);
        hasher.update(patch_sha256.as_bytes());
        hasher.update(b"\x00");
        hasher.update(entry.original_integrity.as_deref().unwrap().as_bytes());
        hasher.update(b"\x01");
        let expected = format!("p-{}", hex::encode(hasher.finalize()));

        let records = lpm_lockfile::LockfilePatches::from([(
            "pkg@1.0.0".to_string(),
            lpm_lockfile::LockfilePatch {
                path: entry.path.clone(),
                sha256: patch_sha256,
                original_integrity: entry.original_integrity.clone(),
                applied: std::collections::BTreeMap::new(),
            },
        )]);
        let fingerprints = compute_patch_fingerprints(
            &patches,
            &records,
            Some(project.path()),
            false,
            false,
            [("pkg", "1.0.0", Some("sha512-baseline"))],
        )
        .unwrap();

        assert_eq!(
            fingerprints.get(&("pkg".to_string(), "1.0.0".to_string())),
            Some(&expected)
        );
    }

    #[test]
    fn compute_patch_fingerprint_stays_bound_to_validated_patch_bytes() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("patches")).unwrap();
        let original = b"validated patch bytes";
        let replacement = b"replacement patch bytes";
        let entry = patch_entry("patches/pkg.patch");
        std::fs::write(project.path().join(&entry.path), original).unwrap();
        let patches = HashMap::from([("pkg@1.0.0".to_string(), entry.clone())]);
        let patch_sha256 = crate::patch_fs::sha256_bytes(original);
        let mut hasher = Sha256::new();
        hasher.update(patch_sha256.as_bytes());
        hasher.update(b"\x00");
        hasher.update(entry.original_integrity.as_deref().unwrap().as_bytes());
        hasher.update(b"\x01");
        let expected = format!("p-{}", hex::encode(hasher.finalize()));
        std::fs::write(project.path().join(&entry.path), replacement).unwrap();

        let records = lpm_lockfile::LockfilePatches::from([(
            "pkg@1.0.0".to_string(),
            lpm_lockfile::LockfilePatch {
                path: entry.path.clone(),
                sha256: patch_sha256,
                original_integrity: entry.original_integrity.clone(),
                applied: std::collections::BTreeMap::new(),
            },
        )]);
        let fingerprints = compute_patch_fingerprints(
            &patches,
            &records,
            None,
            false,
            false,
            [("pkg", "1.0.0", Some("sha512-baseline"))],
        )
        .unwrap();

        assert_eq!(
            fingerprints.get(&("pkg".to_string(), "1.0.0".to_string())),
            Some(&expected)
        );
    }

    #[test]
    fn apply_checksum_guard_rejects_patch_replaced_after_validation() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("patches")).unwrap();
        let entry = patch_entry("patches/pkg.patch");
        std::fs::write(project.path().join(&entry.path), b"validated bytes").unwrap();
        let validated = crate::patch_fs::load_patch_artifact(project.path(), &entry.path).unwrap();
        let record = lpm_lockfile::LockfilePatch {
            path: entry.path.clone(),
            sha256: validated.sha256,
            original_integrity: entry.original_integrity.clone(),
            applied: std::collections::BTreeMap::new(),
        };
        std::fs::write(project.path().join(&entry.path), b"replacement bytes").unwrap();
        let replacement =
            crate::patch_fs::load_patch_artifact(project.path(), &entry.path).unwrap();

        let error = validate_apply_artifact_checksum("pkg@1.0.0", &entry, &replacement, &record)
            .unwrap_err();

        assert!(format!("{error}").contains("changed after validation"));
    }

    #[test]
    fn check_unused_patches_for_lockfile_rejects_stale_patch_and_honors_allow_unused_patches() {
        let mut updated_pkg = super::super::tests::fake_pkg("foo", "1.1.0", true);
        updated_pkg.source = lpm_common::NPM_REGISTRY_URL.to_string();

        let exact_patches =
            HashMap::from([("foo@1.0.0".to_string(), patch_entry("patches/foo.patch"))]);
        let err = check_unused_patches_for_lockfile(
            &exact_patches,
            std::iter::once(&updated_pkg),
            None,
            None,
            None,
            false,
            false,
            true,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("foo@1.0.0"),
            "stale exact patch must fail before mutating lockfile: {err}"
        );

        let omitted = HashMap::from([(("foo".to_string(), "1.0.0".to_string()), None)]);
        check_unused_patches_for_lockfile(
            &exact_patches,
            std::iter::empty(),
            Some(&omitted),
            None,
            None,
            false,
            false,
            true,
        )
        .expect("omitted patch target must satisfy check_unused_patches_for_lockfile");

        let allowed_selectors = HashSet::from(["foo@1.0.0".to_string()]);
        check_unused_patches_for_lockfile(
            &exact_patches,
            std::iter::once(&updated_pkg),
            None,
            None,
            Some(&allowed_selectors),
            false,
            false,
            true,
        )
        .expect("explicitly allowed selector must pass check_unused_patches_for_lockfile");

        check_unused_patches_for_lockfile(
            &exact_patches,
            std::iter::once(&updated_pkg),
            None,
            None,
            None,
            false,
            true,
            true,
        )
        .expect("allowUnusedPatches must permit stale exact patch");

        let mut range_entry = patch_entry("patches/foo.patch");
        range_entry.original_integrity = None;
        let range_patches = HashMap::from([("foo@^1.0.0".to_string(), range_entry)]);
        check_unused_patches_for_lockfile(
            &range_patches,
            std::iter::once(&updated_pkg),
            None,
            None,
            None,
            false,
            false,
            true,
        )
        .expect("matching range patch must pass");
    }
}
