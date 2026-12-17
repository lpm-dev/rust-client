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
            if any_work_done || prior_patch_state.is_none() {
                applied_patches
                    .iter()
                    .map(|a| applied_patch_to_state_hit(a, project_dir))
                    .collect()
            } else {
                // No work done; preserve the previous trace (case 2).
                prior_patch_state
                    .as_ref()
                    .map(|s| s.applied.clone())
                    .unwrap_or_default()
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

pub(super) fn compute_patch_fingerprints<'a>(
    patches: &HashMap<String, PatchedDependencyEntry>,
    patch_records: &lpm_lockfile::LockfilePatches,
    packages: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<HashMap<(String, String), String>, LpmError> {
    use sha2::{Digest, Sha256};

    if patches.is_empty() {
        return Ok(HashMap::new());
    }

    let parsed_entries = parse_sorted_patch_entries(patches)?;
    // Validate every declared patch record binding upfront.
    for (key, _, entry) in &parsed_entries {
        let record = patch_records.get(key).ok_or_else(|| {
            LpmError::Patch(format!(
                "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
            ))
        })?;
        validate_patch_record_binding(key, entry, record)?;
    }

    let mut out = HashMap::with_capacity(patches.len());
    let mut seen_coords: HashSet<(&str, &str)> = HashSet::new();
    for (name, version) in packages {
        if !seen_coords.insert((name, version)) {
            continue;
        }
        let Some((key, parsed_key, entry)) =
            patch_engine::resolve_patch_for_package(&parsed_entries, name, version)?
        else {
            continue;
        };
        let record = &patch_records[key];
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

pub(super) fn registered_patch_targets<'a>(
    patches: &HashMap<String, PatchedDependencyEntry>,
    packages: impl Iterator<Item = &'a InstallPackage>,
) -> Result<HashSet<(String, String)>, LpmError> {
    if patches.is_empty() {
        return Ok(HashSet::new());
    }
    let parsed_entries = parse_sorted_patch_entries(patches)?;
    let mut targets = HashSet::with_capacity(patches.len());
    for package in packages {
        if patch_engine::resolve_patch_for_package(
            &parsed_entries,
            &package.name,
            &package.version,
        )?
        .is_some()
        {
            targets.insert((package.name.clone(), package.version.clone()));
        }
    }
    Ok(targets)
}

pub(super) fn retain_omitted_patch_targets<'a>(
    targets: &mut HashSet<(String, String)>,
    selected: impl Iterator<Item = &'a InstallPackage>,
) {
    if targets.is_empty() {
        return;
    }
    let selected: HashSet<(&str, &str)> = selected
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    targets.retain(|(name, version)| !selected.contains(&(name.as_str(), version.as_str())));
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
    store: &PackageStore,
    project_dir: &Path,
    omitted_targets: &HashSet<(String, String)>,
    uses_virtual_store: bool,
    lpm_root: &lpm_common::LpmRoot,
    require_locked_applied: bool,
    allow_unused_patches: bool,
    json_output: bool,
) -> Result<ApplyPatchesOutcome, LpmError> {
    if patches.is_empty() {
        return Ok(ApplyPatchesOutcome::default());
    }
    let parsed_entries = parse_sorted_patch_entries(patches)?;

    // Always validate every declared patch artifact (path safety + SHA-256),
    // even when unused or omitted, to prevent smuggling unverified files.
    let mut artifacts: HashMap<&str, crate::patch_fs::PatchArtifact> =
        HashMap::with_capacity(parsed_entries.len());
    for (key, _, entry) in &parsed_entries {
        let record = patch_records.get(key).ok_or_else(|| {
            LpmError::Patch(format!(
                "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
            ))
        })?;
        let artifact = crate::patch_fs::load_patch_artifact(project_dir, &entry.path)?;
        validate_apply_artifact_checksum(key, entry, &artifact, record)?;
        artifacts.insert(key.as_str(), artifact);
    }

    // Group materialized locations by distinct (name, version).
    let mut by_coords: std::collections::BTreeMap<(&str, &str), Vec<&MaterializedPackage>> =
        std::collections::BTreeMap::new();
    for location in &link_result.materialized {
        by_coords
            .entry((location.name.as_str(), location.version.as_str()))
            .or_default()
            .push(location);
    }

    let mut matched_selectors: HashSet<&str> = HashSet::with_capacity(parsed_entries.len());
    for (name, version) in omitted_targets {
        if let Some((key, _, _)) =
            patch_engine::resolve_patch_for_package(&parsed_entries, name, version)?
        {
            matched_selectors.insert(key);
        }
    }

    let mut results = Vec::new();
    for ((name, version), locations) in &by_coords {
        let Some((key, parsed_key, entry)) =
            patch_engine::resolve_patch_for_package(&parsed_entries, name, version)?
        else {
            continue;
        };
        matched_selectors.insert(key);
        let record = &patch_records[key];
        let artifact = &artifacts[key];
        let expected_integrity: Option<&str> = if parsed_key.is_exact() {
            entry.original_integrity.as_deref()
        } else if require_locked_applied {
            let locked_applied = record.applied.get(*version).ok_or_else(|| {
                LpmError::Patch(format!(
                    "range patch {key} has no locked baseline integrity for {name}@{version} in lpm.lock — run `lpm install` to refresh lpm.lock"
                ))
            })?;
            Some(locked_applied.original_integrity.as_str())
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
                let candidate =
                    lpm_store::find_v2_baseline_for_package_dir(&location.destination, lpm_root)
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

        let link_writes = if uses_virtual_store {
            Some(lpm_store::begin_v2_link_writes(
                locations
                    .iter()
                    .map(|location| location.destination.as_path()),
                lpm_root,
            )?)
        } else {
            None
        };
        let patch_file = project_dir.join(&artifact.relative_path);
        let mut applied = patch_engine::apply_patch_bytes_from_baseline(
            locations,
            &patch_file,
            &artifact.bytes,
            &baseline,
            name,
            version,
        )?;
        applied.selector = key.to_string();
        drop(link_writes);
        tracing::debug!(
            "patch applied: {key} ({name}@{version}) to {} locations",
            applied.locations_patched.len()
        );
        results.push(applied);
    }

    let mut unused = Vec::new();
    for (key, _, _) in &parsed_entries {
        if matched_selectors.contains(key.as_str()) {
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
            return Err(LpmError::NotFound(format!(
                "{key} declared in lpm.patchedDependencies but not present in node_modules — remove the stale registration with `lpm patch-remove {key}`"
            )));
        }
    }

    Ok(ApplyPatchesOutcome {
        applied: results,
        unused,
    })
}

/// Update `applied.<ver>.original-integrity` on range and unversioned lockfile
/// patch records from the actual baselines applied during this install.
pub(super) fn record_applied_range_patch_integrities(
    patch_records: &mut lpm_lockfile::LockfilePatches,
    applied: &[patch_engine::AppliedPatch],
    omitted_targets: &HashSet<(String, String)>,
) {
    for (selector, record) in patch_records.iter_mut() {
        if record.original_integrity.is_some() {
            record.applied.clear();
            continue;
        }
        let Ok(parsed_key) = patch_engine::parse_persisted_patch_key(selector) else {
            continue;
        };
        let target_name = parsed_key.name();
        let mut next_applied = std::collections::BTreeMap::new();
        // Retain locked applied entries for dev/optional targets omitted by `--omit`.
        for (version, entry) in &record.applied {
            if omitted_targets
                .iter()
                .any(|(name, ver)| name == target_name && ver == version)
            {
                next_applied.insert(version.clone(), entry.clone());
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
    validate_patch_record_binding(key, entry, record)?;
    if artifact.sha256 == record.sha256 {
        return Ok(());
    }
    Err(LpmError::Patch(format!(
        "patch file {} changed after validation; expected {}, found {}",
        entry.path, record.sha256, artifact.sha256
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
        let fingerprints =
            compute_patch_fingerprints(&patches, &records, [("pkg", "1.0.0")]).unwrap();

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
        let fingerprints =
            compute_patch_fingerprints(&patches, &records, [("pkg", "1.0.0")]).unwrap();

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
}
