use super::*;
use lpm_linker::{LinkResult, MaterializedPackage};

pub(super) fn applied_patch_to_state_hit(
    a: &patch_engine::AppliedPatch,
    project_dir: &Path,
) -> patch_state::AppliedPatchHit {
    patch_state::AppliedPatchHit {
        raw_key: format!("{}@{}", a.name, a.version),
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
pub(super) fn compute_patch_fingerprints(
    patches: &HashMap<String, PatchedDependencyEntry>,
    patch_records: &lpm_lockfile::LockfilePatches,
) -> Result<HashMap<(String, String), String>, LpmError> {
    use sha2::{Digest, Sha256};

    if patches.is_empty() {
        return Ok(HashMap::new());
    }

    let mut out = HashMap::with_capacity(patches.len());
    let mut sorted_keys: Vec<&String> = patches.keys().collect();
    sorted_keys.sort();

    for key in sorted_keys {
        let entry = &patches[key];
        let (name, version) = patch_engine::parse_patch_key(key)?;
        let record = patch_records.get(key).ok_or_else(|| {
            LpmError::Patch(format!(
                "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
            ))
        })?;
        validate_patch_record_binding(key, entry, record)?;
        let mut hasher = Sha256::new();
        hasher.update(record.sha256.as_bytes());
        hasher.update(b"\x00");
        hasher.update(entry.original_integrity.as_bytes());
        hasher.update(b"\x01");
        let digest = hasher.finalize();
        out.insert((name, version), format!("p-{}", hex::encode(digest)));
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
    let present: HashSet<(&str, &str)> = packages
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    patches
        .keys()
        .try_fold(HashSet::with_capacity(patches.len()), |mut targets, key| {
            let target = patch_engine::parse_patch_key(key)?;
            if present.contains(&(target.0.as_str(), target.1.as_str())) {
                targets.insert(target);
            }
            Ok(targets)
        })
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

/// Both online (`run_with_options`) and offline (`run_link_and_finish`)
/// install paths call this exact function — there is no parallel apply
/// logic to keep in sync.
///
/// Returns the per-entry [`patch_engine::AppliedPatch`] vector. The
/// caller threads it into the JSON output and the `.lpm/patch-state.json`
/// persist step.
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
) -> Result<Vec<patch_engine::AppliedPatch>, LpmError> {
    if patches.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted_keys: Vec<&String> = patches.keys().collect();
    sorted_keys.sort();
    let mut parsed_entries = Vec::with_capacity(sorted_keys.len());
    for key in sorted_keys {
        let target = patch_engine::parse_patch_key(key)?;
        parsed_entries.push((key, target));
    }
    let declared_targets: HashSet<(&str, &str)> = parsed_entries
        .iter()
        .map(|(_, (name, version))| (name.as_str(), version.as_str()))
        .collect();
    let mut by_target: HashMap<(&str, &str), Vec<&MaterializedPackage>> =
        HashMap::with_capacity(declared_targets.len());
    for location in &link_result.materialized {
        let coords = (location.name.as_str(), location.version.as_str());
        if declared_targets.contains(&coords) {
            by_target.entry(coords).or_default().push(location);
        }
    }
    let mut results = Vec::with_capacity(parsed_entries.len());

    for (key, target) in &parsed_entries {
        let entry = &patches[*key];
        let record = patch_records.get(*key).ok_or_else(|| {
            LpmError::Patch(format!(
                "patch {key} has no checksum record; re-run `lpm install` to refresh lpm.lock"
            ))
        })?;
        let artifact = crate::patch_fs::load_patch_artifact(project_dir, &entry.path)?;
        validate_apply_artifact_checksum(key, entry, &artifact, record)?;
        if omitted_targets.contains(target) {
            continue;
        }
        let (name, version) = target;
        let locations = by_target.get(&(name.as_str(), version.as_str())).ok_or_else(|| {
            LpmError::NotFound(format!(
                "{key} declared in lpm.patchedDependencies but not present in node_modules — remove the stale registration with `lpm patch-remove {key}`"
            ))
        })?;
        let drift = || {
            LpmError::Patch(format!(
                "patch baseline drift for {key}: installed source integrity does not match {} — regenerate with `lpm patch {key}`",
                entry.original_integrity
            ))
        };
        let baseline = if uses_virtual_store {
            let mut resolved = None;
            for location in locations {
                let candidate =
                    lpm_store::find_v2_baseline_for_package_dir(&location.destination, lpm_root)
                        .ok_or_else(drift)?;
                if candidate.integrity != entry.original_integrity {
                    return Err(drift());
                }
                resolved = Some(candidate);
            }
            resolved.ok_or_else(drift)?
        } else {
            let package_dir = store.package_dir(name, version);
            let integrity = lpm_store::read_stored_integrity(&package_dir).ok_or_else(drift)?;
            if integrity != entry.original_integrity {
                return Err(drift());
            }
            for location in locations {
                if lpm_store::read_stored_integrity(&location.destination).as_deref()
                    != Some(entry.original_integrity.as_str())
                {
                    return Err(drift());
                }
            }
            lpm_store::InstalledPackageBaseline {
                pristine_dir: package_dir.clone(),
                package_dir,
                integrity,
                layout: lpm_store::PackageBaselineLayout::V1,
            }
        };
        // A patch writes into each link entry in place. Held until the last
        // write, these locks keep other installs from checking the entries
        // meanwhile, and the snapshots they remove make the next install
        // compare content, so a patch that stops partway is repaired.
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
        let applied = patch_engine::apply_patch_bytes_from_baseline(
            locations,
            &patch_file,
            &artifact.bytes,
            &baseline,
            name,
            version,
        )?;
        drop(link_writes);
        tracing::debug!(
            "patch applied: {key} to {} locations",
            applied.locations_patched.len()
        );
        results.push(applied);
    }
    Ok(results)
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
            original_integrity: "sha512-baseline".to_string(),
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
        hasher.update(entry.original_integrity.as_bytes());
        hasher.update(b"\x01");
        let expected = format!("p-{}", hex::encode(hasher.finalize()));

        let records = lpm_lockfile::LockfilePatches::from([(
            "pkg@1.0.0".to_string(),
            lpm_lockfile::LockfilePatch {
                path: entry.path.clone(),
                sha256: patch_sha256,
                original_integrity: entry.original_integrity.clone(),
            },
        )]);
        let fingerprints = compute_patch_fingerprints(&patches, &records).unwrap();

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
        hasher.update(entry.original_integrity.as_bytes());
        hasher.update(b"\x01");
        let expected = format!("p-{}", hex::encode(hasher.finalize()));
        std::fs::write(project.path().join(&entry.path), replacement).unwrap();

        let records = lpm_lockfile::LockfilePatches::from([(
            "pkg@1.0.0".to_string(),
            lpm_lockfile::LockfilePatch {
                path: entry.path.clone(),
                sha256: patch_sha256,
                original_integrity: entry.original_integrity.clone(),
            },
        )]);
        let fingerprints = compute_patch_fingerprints(&patches, &records).unwrap();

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
        };
        std::fs::write(project.path().join(&entry.path), b"replacement bytes").unwrap();
        let replacement =
            crate::patch_fs::load_patch_artifact(project.path(), &entry.path).unwrap();

        let error = validate_apply_artifact_checksum("pkg@1.0.0", &entry, &replacement, &record)
            .unwrap_err();

        assert!(format!("{error}").contains("changed after validation"));
    }
}
