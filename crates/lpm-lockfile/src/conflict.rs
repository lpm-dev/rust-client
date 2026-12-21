//! Git merge-conflict detection and automatic two-sided repair for `lpm.lock`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::Path;
use std::sync::Arc;

use crate::error::LockfileError;
use crate::fixed_point::{verify_artifact_consistency, verify_frozen_fixed_point_for_layout};
use crate::model::{
    ImporterSnapshot, LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS, LockedPackage, Lockfile,
    ValidatedLockfile, validate_importer_path, workspace_package_id_matches_for_version,
};

/// A 2-way or diff3 conflict on a large lockfile can be up to ~3x the size of
/// one clean lockfile on disk.
const CONFLICTED_LOCKFILE_SIZE_CAP_BYTES: u64 = crate::TOML_LOCKFILE_SIZE_CAP_BYTES * 3;
const MIGRATED_LOCKFILE_RESOLVER: &str = "migrate";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitConflictedLockfile {
    pub ours: String,
    pub theirs: String,
    pub hunk_count: usize,
}

#[derive(Debug, Clone)]
pub struct ConflictedLockfileRepair {
    pub hunk_count: usize,
    pub parsed_sides: usize,
    pub dropped_side_note: Option<String>,
    pub merged_lockfile: ValidatedLockfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictState {
    Outside,
    InOurs { marker_len: usize },
    InBase { marker_len: usize },
    InTheirs { marker_len: usize },
}

fn marker_run_len(line: &str, ch: u8, allow_label: bool) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut len = 0usize;
    while len < bytes.len() && bytes[len] == ch {
        len += 1;
    }
    if len < 7 {
        return None;
    }
    if len == bytes.len() || (allow_label && bytes[len] == b' ') {
        Some(len)
    } else {
        None
    }
}

fn is_ours_marker(line: &str) -> Option<usize> {
    marker_run_len(line, b'<', true)
}

fn is_base_marker(line: &str) -> Option<usize> {
    marker_run_len(line, b'|', true)
}

fn is_sep_marker(line: &str) -> Option<usize> {
    marker_run_len(line, b'=', false)
}

fn is_theirs_marker(line: &str) -> Option<usize> {
    marker_run_len(line, b'>', true)
}

/// Return `true` when `content` contains at least one complete git merge
/// conflict marker block (`<<<<<<<` ... `=======` ... `>>>>>>>`, supporting
/// custom `conflict-marker-size >= 7` and leading UTF-8 BOM).
pub fn has_git_conflict_markers(content: &str) -> bool {
    let content = lpm_common::strip_utf8_bom_str(content);
    let mut open_len: Option<usize> = None;
    let mut saw_sep = false;
    for raw_line in content.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(len) = is_ours_marker(line)
            && open_len.is_none()
        {
            open_len = Some(len);
            saw_sep = false;
        } else if let Some(expected) = open_len {
            if !saw_sep && is_sep_marker(line) == Some(expected) {
                saw_sep = true;
            } else if saw_sep && is_theirs_marker(line) == Some(expected) {
                return true;
            }
        }
    }
    false
}

/// Stream-scan `path` (bounded to `3 * TOML_LOCKFILE_SIZE_CAP_BYTES`) and
/// report whether it contains a git merge conflict marker block without
/// loading the whole file into memory or blocking on FIFOs/special files.
pub fn file_has_git_conflict_markers(path: &Path) -> bool {
    let Ok((file, meta)) = lpm_common::open_regular_file_nonblocking(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > CONFLICTED_LOCKFILE_SIZE_CAP_BYTES {
        return false;
    }
    let mut reader = BufReader::new(file.take(CONFLICTED_LOCKFILE_SIZE_CAP_BYTES));
    let mut line = String::new();
    let mut first_line = true;
    let mut open_len: Option<usize> = None;
    let mut saw_sep = false;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        let mut trimmed = line.as_str();
        if first_line {
            trimmed = lpm_common::strip_utf8_bom_str(trimmed);
            first_line = false;
        }
        let trimmed = trimmed
            .strip_suffix('\n')
            .unwrap_or(trimmed)
            .strip_suffix('\r')
            .unwrap_or_else(|| trimmed.strip_suffix('\n').unwrap_or(trimmed));
        if let Some(len) = is_ours_marker(trimmed)
            && open_len.is_none()
        {
            open_len = Some(len);
            saw_sep = false;
        } else if let Some(expected) = open_len {
            if !saw_sep && is_sep_marker(trimmed) == Some(expected) {
                saw_sep = true;
            } else if saw_sep && is_theirs_marker(trimmed) == Some(expected) {
                return true;
            }
        }
    }
}

/// Read a conflicted lockfile using the expanded 3x size cap (allowing diff3
/// conflicts on large lockfiles) while enforcing regular-file safety.
pub fn read_conflicted_lockfile_text(path: &Path) -> Result<String, LockfileError> {
    let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
        path,
        CONFLICTED_LOCKFILE_SIZE_CAP_BYTES,
    )
    .map_err(|err| LockfileError::Io(err.to_string()))?;
    Ok(content)
}

/// Split a git-conflicted `lpm.lock` (2-way or diff3) into clean `ours` and
/// `theirs` TOML documents.
pub fn split_git_conflict_sides(content: &str) -> Result<SplitConflictedLockfile, LockfileError> {
    let content = lpm_common::strip_utf8_bom_str(content);
    let cap = crate::TOML_LOCKFILE_SIZE_CAP_BYTES as usize;
    let mut ours = String::with_capacity(content.len().min(cap));
    let mut theirs = String::with_capacity(content.len().min(cap));
    let mut state = ConflictState::Outside;
    let mut hunk_count = 0usize;

    for segment in content.split_inclusive('\n') {
        let line = segment
            .strip_suffix('\n')
            .unwrap_or(segment)
            .strip_suffix('\r')
            .unwrap_or_else(|| segment.strip_suffix('\n').unwrap_or(segment));

        match state {
            ConflictState::Outside => {
                if let Some(marker_len) = is_ours_marker(line) {
                    state = ConflictState::InOurs { marker_len };
                    hunk_count += 1;
                } else if is_base_marker(line).is_some()
                    || is_sep_marker(line).is_some()
                    || is_theirs_marker(line).is_some()
                {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (unexpected marker outside conflict block)".to_string(),
                    ));
                } else {
                    if ours.len().saturating_add(segment.len()) > cap
                        || theirs.len().saturating_add(segment.len()) > cap
                    {
                        return Err(LockfileError::Deserialize(format!(
                            "reconstructed lockfile side exceeds {cap}-byte limit"
                        )));
                    }
                    ours.push_str(segment);
                    theirs.push_str(segment);
                }
            }
            ConflictState::InOurs { marker_len } => {
                if is_base_marker(line) == Some(marker_len) {
                    state = ConflictState::InBase { marker_len };
                } else if is_sep_marker(line) == Some(marker_len) {
                    state = ConflictState::InTheirs { marker_len };
                } else if is_ours_marker(line) == Some(marker_len)
                    || is_theirs_marker(line) == Some(marker_len)
                {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (nested or out-of-order marker)".to_string(),
                    ));
                } else {
                    if ours.len().saturating_add(segment.len()) > cap {
                        return Err(LockfileError::Deserialize(format!(
                            "reconstructed lockfile side exceeds {cap}-byte limit"
                        )));
                    }
                    ours.push_str(segment);
                }
            }
            ConflictState::InBase { marker_len } => {
                if is_sep_marker(line) == Some(marker_len) {
                    state = ConflictState::InTheirs { marker_len };
                } else if is_ours_marker(line) == Some(marker_len)
                    || is_base_marker(line) == Some(marker_len)
                    || is_theirs_marker(line) == Some(marker_len)
                {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (invalid marker inside diff3 base section)".to_string(),
                    ));
                }
            }
            ConflictState::InTheirs { marker_len } => {
                if is_theirs_marker(line) == Some(marker_len) {
                    state = ConflictState::Outside;
                } else if is_ours_marker(line) == Some(marker_len)
                    || is_base_marker(line) == Some(marker_len)
                    || is_sep_marker(line) == Some(marker_len)
                {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (nested marker in theirs section)".to_string(),
                    ));
                } else {
                    if theirs.len().saturating_add(segment.len()) > cap {
                        return Err(LockfileError::Deserialize(format!(
                            "reconstructed lockfile side exceeds {cap}-byte limit"
                        )));
                    }
                    theirs.push_str(segment);
                }
            }
        }
    }

    if state != ConflictState::Outside {
        return Err(LockfileError::Deserialize(
            "malformed git conflict markers in lpm.lock (unterminated conflict block)".to_string(),
        ));
    }
    if hunk_count == 0 {
        return Err(LockfileError::Deserialize(
            "no git conflict markers found in lpm.lock".to_string(),
        ));
    }
    if ours.len() > cap || theirs.len() > cap {
        return Err(LockfileError::Deserialize(format!(
            "reconstructed lockfile side exceeds {cap}-byte limit"
        )));
    }

    Ok(SplitConflictedLockfile {
        ours,
        theirs,
        hunk_count,
    })
}

fn has_migrated_resolver_header(text: &str) -> bool {
    let mut in_metadata = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_metadata = line == "[metadata]";
            continue;
        }
        if in_metadata
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "resolved-with"
            && matches!(
                val.split('#').next().map(str::trim),
                Some("\"migrate\"") | Some("'migrate'")
            )
        {
            return true;
        }
    }
    false
}

/// Repair a git-conflicted `lpm.lock` by splitting both sides, combining
/// content-addressed workspace package tables from both sides (so partial
/// `git merge-file` hunks where clean importer sections reference rows from
/// either side still resolve cleanly!), and merging intact importer snapshots.
///
/// When both sides define the same importer with different snapshots,
/// `prefer_theirs(importer_key, ours_snapshot, theirs_snapshot)` selects which
/// side to keep.
pub fn repair_conflicted_lockfile_with_selector<F>(
    content: &str,
    prefer_theirs: F,
) -> Result<ConflictedLockfileRepair, LockfileError>
where
    F: Fn(&str, &ImporterSnapshot, &ImporterSnapshot) -> bool,
{
    let SplitConflictedLockfile {
        ours: ours_text,
        theirs: theirs_text,
        hunk_count,
    } = split_git_conflict_sides(content)?;

    // Check both sides' `[metadata]` headers before parsing so a migrated side
    // that fails TOML parsing later in the file cannot be silently discarded.
    if has_migrated_resolver_header(&ours_text) || has_migrated_resolver_header(&theirs_text) {
        return Err(LockfileError::Deserialize(
            "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually or re-run `lpm migrate` to preserve migrated integrity guarantees".to_string(),
        ));
    }

    // Parse each side structurally and drop the raw TOML strings immediately
    // to avoid holding raw buffers + parsed graphs concurrently.
    let ours_raw = crate::toml_reader::deserialize_lockfile_from_toml(&ours_text);
    drop(ours_text);
    let theirs_raw = crate::toml_reader::deserialize_lockfile_from_toml(&theirs_text);
    drop(theirs_text);

    match (ours_raw, theirs_raw) {
        (Ok(ours), Ok(theirs)) => {
            if ours.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER)
                || theirs.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER)
            {
                return Err(LockfileError::Deserialize(
                    "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually or re-run `lpm migrate` to preserve migrated integrity guarantees".to_string(),
                ));
            }
            let (merged_lockfile, parsed_sides, dropped_side_note) =
                merge_raw_lockfiles(ours, theirs, prefer_theirs)?;
            Ok(ConflictedLockfileRepair {
                hunk_count,
                parsed_sides,
                dropped_side_note,
                merged_lockfile,
            })
        }
        (Ok(ours), Err(theirs_err)) => {
            if ours.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER) {
                return Err(LockfileError::Deserialize(
                    "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually".to_string(),
                ));
            }
            let validated = validate_single_side(ours)?;
            Ok(ConflictedLockfileRepair {
                hunk_count,
                parsed_sides: 1,
                dropped_side_note: Some(format!("theirs side could not be parsed: {theirs_err}")),
                merged_lockfile: validated,
            })
        }
        (Err(ours_err), Ok(theirs)) => {
            if theirs.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER) {
                return Err(LockfileError::Deserialize(
                    "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually".to_string(),
                ));
            }
            let validated = validate_single_side(theirs)?;
            Ok(ConflictedLockfileRepair {
                hunk_count,
                parsed_sides: 1,
                dropped_side_note: Some(format!("ours side could not be parsed: {ours_err}")),
                merged_lockfile: validated,
            })
        }
        (Err(ours_err), Err(theirs_err)) => Err(LockfileError::Deserialize(format!(
            "could not parse either side of conflicted lpm.lock (ours: {ours_err}; theirs: {theirs_err})"
        ))),
    }
}

/// Repair a git-conflicted `lpm.lock`, defaulting to `ours` when both sides
/// modify the same importer.
pub fn repair_conflicted_lockfile(
    content: &str,
) -> Result<ConflictedLockfileRepair, LockfileError> {
    repair_conflicted_lockfile_with_selector(content, |_, _, _| false)
}

fn validate_single_side(raw: Lockfile) -> Result<ValidatedLockfile, LockfileError> {
    let expected_workspace = raw.has_workspace_projections();
    let validated = Lockfile::validate_deserialized(raw)?;
    verify_frozen_fixed_point_for_layout(&validated, Some(expected_workspace))?;
    Ok(ValidatedLockfile(Arc::new(validated)))
}

fn normalize_to_workspace_union(side: Lockfile) -> Result<Lockfile, LockfileError> {
    if side.has_workspace_projections() {
        return Ok(side);
    }
    let resolver = side
        .metadata
        .resolved_with
        .clone()
        .unwrap_or_else(|| crate::DEFAULT_RESOLVED_WITH.to_string());
    let mut union = Lockfile::new_with_resolver(&resolver);
    let version = side
        .metadata
        .lockfile_version
        .max(LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS);
    union.metadata.lockfile_version = version;
    union.runtimes = side.runtimes.clone();
    union.absorb_importer(".", side)?;
    Ok(union)
}

fn remap_snapshot_ids(
    snap: &ImporterSnapshot,
    remap: &std::collections::HashMap<String, String>,
) -> Option<ImporterSnapshot> {
    if remap.is_empty() {
        return Some(snap.clone());
    }
    let mut cloned = snap.clone();
    let mut remapped = Vec::with_capacity(snap.locked_packages.len());
    for id in &snap.locked_packages {
        let next = remap.get(id)?;
        remapped.push(next.clone());
    }
    cloned.locked_packages = remapped;
    Some(cloned)
}

fn candidate_snapshot_is_valid(
    snap: &ImporterSnapshot,
    combined_packages: &BTreeMap<String, LockedPackage>,
    version: u32,
    resolver: &str,
) -> bool {
    let mut single = Lockfile::new_with_resolver(resolver);
    single.metadata.lockfile_version = version;
    for id in &snap.locked_packages {
        let Some(pkg) = combined_packages.get(id) else {
            return false;
        };
        single.packages.push(pkg.clone());
    }
    single.root_resolutions = snap.root_resolutions.clone();
    single.root_aliases = snap.root_aliases.clone();
    single.ambient_peer_installs = snap.ambient_peer_installs.clone();
    single.patches = snap.patches.clone();
    single.catalogs = snap.catalog_resolutions.clone();
    single.provenance = snap.provenance.clone();
    single.removed_peers = snap.removed_peers.clone();
    single
        .importers
        .insert(".".to_string(), snap.without_projection());
    Lockfile::validate_deserialized(single).is_ok()
}

fn merge_raw_lockfiles<F>(
    ours: Lockfile,
    theirs: Lockfile,
    prefer_theirs: F,
) -> Result<(ValidatedLockfile, usize, Option<String>), LockfileError>
where
    F: Fn(&str, &ImporterSnapshot, &ImporterSnapshot) -> bool,
{
    let ours_ws = ours.has_workspace_projections();
    let theirs_ws = theirs.has_workspace_projections();

    if !ours_ws && !theirs_ws {
        let pick_theirs = match (ours.importers.get("."), theirs.importers.get(".")) {
            (Some(ours_snap), Some(theirs_snap)) => {
                ours_snap != theirs_snap && prefer_theirs(".", ours_snap, theirs_snap)
            }
            (None, Some(_)) => true,
            _ => false,
        };
        let (first_label, first, second_label, second) = if pick_theirs {
            ("theirs", theirs, "ours", ours)
        } else {
            ("ours", ours, "theirs", theirs)
        };
        return match validate_single_side(first) {
            Ok(valid) => Ok((
                valid,
                1,
                Some(format!("kept {first_label} side for standalone lockfile")),
            )),
            Err(first_err) => match validate_single_side(second) {
                Ok(valid) => Ok((
                    valid,
                    1,
                    Some(format!(
                        "kept {second_label} side ({first_label} failed validation: {first_err})"
                    )),
                )),
                Err(second_err) => Err(LockfileError::Deserialize(format!(
                    "neither standalone conflict side validated ({first_label}: {first_err}; {second_label}: {second_err})"
                ))),
            },
        };
    }

    // Normalize any standalone side into a workspace union so mixed
    // standalone+workspace conflicts preserve root pins instead of dropping them.
    let ours = normalize_to_workspace_union(ours)?;
    let theirs = normalize_to_workspace_union(theirs)?;

    // Workspace union merge: when git merges a workspace lockfile, clean hunks
    // in `[importers."packages/b"]` often reference `[workspace-packages."sha256:..."]`
    // rows that sit in the opposite side's conflict hunk. Because workspace
    // package rows are content-addressed, combining verified rows from BOTH
    // sides recovers every intact importer from real `git merge-file` outputs
    // in O(P + sum(K)) with zero TOML round-trips.
    let target_version = ours
        .metadata
        .lockfile_version
        .max(theirs.metadata.lockfile_version)
        .max(LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS);

    let mut combined_packages: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut ours_remap: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut theirs_remap: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    for (version, table, remap) in [
        (
            ours.metadata.lockfile_version,
            &ours.workspace_packages,
            &mut ours_remap,
        ),
        (
            theirs.metadata.lockfile_version,
            &theirs.workspace_packages,
            &mut theirs_remap,
        ),
    ] {
        for (id, pkg) in table {
            if !workspace_package_id_matches_for_version(pkg, version, id) {
                return Err(LockfileError::Deserialize(format!(
                    "conflicted workspace package {id:?} does not match its content address"
                )));
            }
            if version == target_version {
                combined_packages
                    .entry(id.clone())
                    .or_insert_with(|| pkg.clone());
            } else {
                let rekeyed = crate::model::workspace_package_id_for_version(pkg, target_version);
                remap.insert(id.clone(), rekeyed.clone());
                combined_packages
                    .entry(rekeyed)
                    .or_insert_with(|| pkg.clone());
            }
        }
    }

    // Fail closed if the combined workspace rows record contradictory integrity
    // hashes for the same remote/registry `(name, version, source)` artifact.
    verify_artifact_consistency(combined_packages.values())?;

    let resolver = ours
        .metadata
        .resolved_with
        .as_deref()
        .or(theirs.metadata.resolved_with.as_deref())
        .unwrap_or(crate::DEFAULT_RESOLVED_WITH);
    let mut merged = Lockfile::new_with_resolver(resolver);
    merged.metadata.lockfile_version = target_version;

    let mut all_importers = BTreeSet::new();
    for key in ours.importers.keys() {
        all_importers.insert(key.clone());
    }
    for key in theirs.importers.keys() {
        all_importers.insert(key.clone());
    }

    for importer in all_importers {
        validate_importer_path(&importer)?;
        let ours_candidate = ours
            .importers
            .get(&importer)
            .and_then(|snap| remap_snapshot_ids(snap, &ours_remap))
            .filter(|snap| {
                candidate_snapshot_is_valid(snap, &combined_packages, target_version, resolver)
            });
        let theirs_candidate = theirs
            .importers
            .get(&importer)
            .and_then(|snap| remap_snapshot_ids(snap, &theirs_remap))
            .filter(|snap| {
                candidate_snapshot_is_valid(snap, &combined_packages, target_version, resolver)
            });

        let chosen_snap = match (ours_candidate, theirs_candidate) {
            (Some(o), None) => Some(o),
            (None, Some(t)) => Some(t),
            (Some(o), Some(t)) => {
                if o != t && prefer_theirs(&importer, &o, &t) {
                    Some(t)
                } else {
                    Some(o)
                }
            }
            (None, None) => None,
        };

        let Some(snap) = chosen_snap else {
            // Importer was damaged on both sides (e.g., partial hunk inside its
            // own table); omit only this importer so install re-resolves it.
            continue;
        };

        for id in &snap.locked_packages {
            if let Some(pkg) = combined_packages.get(id) {
                merged
                    .workspace_packages
                    .entry(id.clone())
                    .or_insert_with(|| pkg.clone());
            }
        }
        merged.importers.insert(importer, snap);
    }

    let mut runtimes = theirs.runtimes;
    for (kind, pin) in ours.runtimes {
        runtimes.insert(kind, pin);
    }
    if !runtimes.is_empty() {
        merged.runtimes = runtimes;
    }

    let validated = Lockfile::validate_deserialized(merged)?;
    verify_frozen_fixed_point_for_layout(&validated, Some(true))?;
    Ok((ValidatedLockfile(Arc::new(validated)), 2, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{LockedRootResolution, Lockfile};

    fn sample_pkg(name: &str, version: &str, path: &str, integrity_char: char) -> LockedPackage {
        let source = "registry+https://registry.npmjs.org";
        let pad: String = std::iter::repeat_n('A', 85).collect();
        LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                name, version, source, path,
            )),
            name: name.to_string(),
            version: version.to_string(),
            integrity: Some(format!("sha512-{integrity_char}{pad}==")),
            source: Some(source.to_string()),
            ..Default::default()
        }
    }

    fn standalone_with(pkgs: &[(&str, &str, char)]) -> Lockfile {
        let mut lf = Lockfile::new();
        let mut snap = ImporterSnapshot::default();
        for &(name, version, ch) in pkgs {
            let pkg = sample_pkg(name, version, &format!("root/{name}"), ch);
            lf.root_resolutions.insert(
                name.to_string(),
                LockedRootResolution {
                    instance_id: pkg.instance_id,
                    package: name.to_string(),
                    version: version.to_string(),
                    source: pkg.source.clone(),
                },
            );
            lf.packages.push(pkg);
            snap.dependencies
                .insert(name.to_string(), format!("^{version}"));
        }
        lf.packages.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.instance_id.cmp(&b.instance_id))
        });
        lf.importers.insert(".".to_string(), snap);
        lf
    }

    #[test]
    fn detects_two_way_diff3_bom_and_custom_marker_lengths() {
        assert!(!has_git_conflict_markers(
            "[metadata]\nlockfile-version = 16\n"
        ));
        assert!(!has_git_conflict_markers("# ===== heading =====\n"));

        let bom_two_way = "\u{feff}<<<<<<< HEAD\nb\n=======\nc\n>>>>>>> branch\nd\n";
        assert!(has_git_conflict_markers(bom_two_way));
        let split = split_git_conflict_sides(bom_two_way).unwrap();
        assert_eq!(split.hunk_count, 1);
        assert_eq!(split.ours, "b\nd\n");
        assert_eq!(split.theirs, "c\nd\n");

        let custom_len =
            "a\n<<<<<<<<< HEAD\nb\n||||||||| base\nold\n=========\nc\n>>>>>>>>> branch\nd\n";
        assert!(has_git_conflict_markers(custom_len));
        let split9 = split_git_conflict_sides(custom_len).unwrap();
        assert_eq!(split9.hunk_count, 1);
        assert_eq!(split9.ours, "a\nb\nd\n");
        assert_eq!(split9.theirs, "a\nc\nd\n");
    }

    #[test]
    fn rejects_unterminated_and_nested_conflict_markers() {
        let unterminated = "a\n<<<<<<< HEAD\nb\n=======\nc\n";
        assert!(split_git_conflict_sides(unterminated).is_err());

        let nested =
            "a\n<<<<<<< HEAD\n<<<<<<< inner\n=======\n>>>>>>> inner\n=======\nc\n>>>>>>> branch\n";
        assert!(split_git_conflict_sides(nested).is_err());
    }

    #[test]
    fn repairs_real_git_merge_file_partial_workspace_package_table_conflict() {
        let mut base = Lockfile::new();
        base.absorb_importer("packages/a", standalone_with(&[("shared", "1.0.0", 'A')]))
            .unwrap();
        base.absorb_importer("packages/b", standalone_with(&[("shared", "1.0.0", 'A')]))
            .unwrap();

        let mut ours = base.clone();
        ours.absorb_importer(
            "packages/a",
            standalone_with(&[("shared", "1.0.0", 'A'), ("pkg-a", "1.0.0", 'B')]),
        )
        .unwrap();

        let mut theirs = base.clone();
        theirs
            .absorb_importer(
                "packages/b",
                standalone_with(&[("shared", "1.0.0", 'A'), ("pkg-b", "1.0.0", 'C')]),
            )
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let base_p = dir.path().join("base.lock");
        let ours_p = dir.path().join("ours.lock");
        let theirs_p = dir.path().join("theirs.lock");
        std::fs::write(&base_p, base.to_toml().unwrap()).unwrap();
        std::fs::write(&ours_p, ours.to_toml().unwrap()).unwrap();
        std::fs::write(&theirs_p, theirs.to_toml().unwrap()).unwrap();

        // Run real `git merge-file -p ours base theirs` (both 2-way and diff3).
        for extra in [&[][..], &["--diff3"][..]] {
            let output = std::process::Command::new("git")
                .arg("merge-file")
                .arg("-p")
                .args(extra)
                .arg(&ours_p)
                .arg(&base_p)
                .arg(&theirs_p)
                .output()
                .expect("git merge-file");
            let merged_text = String::from_utf8(output.stdout).unwrap();
            assert!(
                has_git_conflict_markers(&merged_text),
                "fixture must produce real git merge-file conflict markers"
            );
            let repaired =
                repair_conflicted_lockfile_with_selector(&merged_text, |importer, _o, _t| {
                    importer == "packages/b"
                })
                .expect("real git merge-file workspace conflict must repair cleanly");
            let lf = repaired.merged_lockfile.as_lockfile();
            assert!(
                lf.importers["packages/a"]
                    .dependencies
                    .contains_key("pkg-a"),
                "packages/a must keep pkg-a"
            );
            assert!(
                lf.importers["packages/b"]
                    .dependencies
                    .contains_key("pkg-b"),
                "packages/b must keep pkg-b"
            );
        }
    }

    #[test]
    fn same_member_hybrid_conflict_omits_only_damaged_importer_and_keeps_others() {
        let mut base = Lockfile::new();
        base.absorb_importer("packages/a", standalone_with(&[("shared", "1.0.0", 'A')]))
            .unwrap();
        base.absorb_importer(
            "packages/keep",
            standalone_with(&[("keep-pkg", "1.0.0", 'K')]),
        )
        .unwrap();

        let mut ours = base.clone();
        ours.absorb_importer(
            "packages/a",
            standalone_with(&[("shared", "1.0.0", 'A'), ("alpha", "1.0.0", 'B')]),
        )
        .unwrap();

        let mut theirs = base.clone();
        theirs
            .absorb_importer(
                "packages/a",
                standalone_with(&[("shared", "1.0.0", 'A'), ("zulu", "1.0.0", 'C')]),
            )
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let base_p = dir.path().join("base.lock");
        let ours_p = dir.path().join("ours.lock");
        let theirs_p = dir.path().join("theirs.lock");
        std::fs::write(&base_p, base.to_toml().unwrap()).unwrap();
        std::fs::write(&ours_p, ours.to_toml().unwrap()).unwrap();
        std::fs::write(&theirs_p, theirs.to_toml().unwrap()).unwrap();

        let output = std::process::Command::new("git")
            .args(["merge-file", "-p"])
            .arg(&ours_p)
            .arg(&base_p)
            .arg(&theirs_p)
            .output()
            .expect("git merge-file");
        let merged_text = String::from_utf8(output.stdout).unwrap();
        assert!(has_git_conflict_markers(&merged_text));
        let repaired = repair_conflicted_lockfile(&merged_text)
            .expect("same-member hybrid conflict must omit only the damaged member");
        let lf = repaired.merged_lockfile.as_lockfile();
        assert!(lf.importers.contains_key("packages/keep"));
    }

    #[test]
    fn mixed_standalone_and_workspace_conflict_preserves_root_locked_packages() {
        let ours_standalone = standalone_with(&[("alpha", "1.0.0", 'A'), ("beta", "1.0.0", 'B')]);
        let mut theirs_union = Lockfile::new();
        theirs_union
            .absorb_importer(".", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        theirs_union
            .absorb_importer("packages/a", standalone_with(&[("gamma", "1.0.0", 'C')]))
            .unwrap();
        let conflicted = format!(
            "<<<<<<< HEAD\n{}=======\n{}>>>>>>> branch\n",
            ours_standalone.to_toml().unwrap(),
            theirs_union.to_toml().unwrap()
        );
        let repaired = repair_conflicted_lockfile(&conflicted)
            .expect("mixed standalone+workspace conflict must repair cleanly");
        let lf = repaired.merged_lockfile.as_lockfile();
        assert_eq!(lf.importers["."].locked_packages.len(), 2);
        assert!(lf.importers.contains_key("packages/a"));
    }

    #[test]
    fn refuses_automatic_repair_on_migrated_lockfiles() {
        let mut ours = standalone_with(&[("alpha", "1.0.0", 'A')]);
        ours.metadata.resolved_with = Some("migrate".to_string());
        let theirs = standalone_with(&[("beta", "1.0.0", 'B')]);
        let conflicted = format!(
            "<<<<<<< HEAD\n{}=======\n{}>>>>>>> branch\n",
            ours.to_toml().unwrap(),
            theirs.to_toml().unwrap()
        );
        let err = repair_conflicted_lockfile(&conflicted)
            .unwrap_err()
            .to_string();
        assert!(err.contains("migrated lockfile"), "{err}");
    }
}
