//! Git merge-conflict detection and automatic two-sided repair for `lpm.lock`.

use std::collections::BTreeSet;
use std::path::Path;

use crate::error::LockfileError;
use crate::model::{ImporterSnapshot, Lockfile, ValidatedLockfile};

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
    pub merged_lockfile: ValidatedLockfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictState {
    Outside,
    InOurs,
    InBase,
    InTheirs,
}

fn is_ours_marker(line: &str) -> bool {
    line == "<<<<<<<" || line.starts_with("<<<<<<< ")
}

fn is_base_marker(line: &str) -> bool {
    line == "|||||||" || line.starts_with("||||||| ")
}

fn is_sep_marker(line: &str) -> bool {
    line == "======="
}

fn is_theirs_marker(line: &str) -> bool {
    line == ">>>>>>>" || line.starts_with(">>>>>>> ")
}

/// Return `true` when `content` contains at least one complete git merge
/// conflict marker block (`<<<<<<<` ... `=======` ... `>>>>>>>`).
pub fn has_git_conflict_markers(content: &str) -> bool {
    let mut saw_ours = false;
    let mut saw_sep = false;
    for raw_line in content.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if is_ours_marker(line) {
            saw_ours = true;
            saw_sep = false;
        } else if saw_ours && is_sep_marker(line) {
            saw_sep = true;
        } else if saw_ours && saw_sep && is_theirs_marker(line) {
            return true;
        }
    }
    false
}

/// Read `path` (bounded by `TOML_LOCKFILE_SIZE_CAP_BYTES`) and report whether
/// it contains git merge conflict markers.
pub fn file_has_git_conflict_markers(path: &Path) -> bool {
    lpm_common::read_text_file_capped(path, crate::TOML_LOCKFILE_SIZE_CAP_BYTES)
        .ok()
        .is_some_and(|raw| has_git_conflict_markers(&raw))
}

/// Split a git-conflicted `lpm.lock` (2-way or diff3) into clean `ours` and
/// `theirs` TOML documents.
pub fn split_git_conflict_sides(content: &str) -> Result<SplitConflictedLockfile, LockfileError> {
    let mut ours = String::with_capacity(content.len());
    let mut theirs = String::with_capacity(content.len());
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
                if is_ours_marker(line) {
                    state = ConflictState::InOurs;
                    hunk_count += 1;
                } else if is_base_marker(line) || is_sep_marker(line) || is_theirs_marker(line) {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (unexpected marker outside conflict block)".to_string(),
                    ));
                } else {
                    ours.push_str(segment);
                    theirs.push_str(segment);
                }
            }
            ConflictState::InOurs => {
                if is_base_marker(line) {
                    state = ConflictState::InBase;
                } else if is_sep_marker(line) {
                    state = ConflictState::InTheirs;
                } else if is_ours_marker(line) || is_theirs_marker(line) {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (nested or out-of-order marker)".to_string(),
                    ));
                } else {
                    ours.push_str(segment);
                }
            }
            ConflictState::InBase => {
                if is_sep_marker(line) {
                    state = ConflictState::InTheirs;
                } else if is_ours_marker(line) || is_base_marker(line) || is_theirs_marker(line) {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (invalid marker inside diff3 base section)".to_string(),
                    ));
                }
            }
            ConflictState::InTheirs => {
                if is_theirs_marker(line) {
                    state = ConflictState::Outside;
                } else if is_ours_marker(line) || is_base_marker(line) || is_sep_marker(line) {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (nested marker in theirs section)".to_string(),
                    ));
                } else {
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

    Ok(SplitConflictedLockfile {
        ours,
        theirs,
        hunk_count,
    })
}

/// Repair a git-conflicted `lpm.lock` by parsing both sides and merging their
/// intact importer projections.
///
/// When both sides define the same workspace importer with different snapshots,
/// `prefer_theirs(importer_key, ours_snapshot, theirs_snapshot)` selects which
/// side to preserve (for example, whichever matches the current merged
/// `package.json`). Importers that changed on both sides will still be
/// re-resolved cleanly during install.
pub fn repair_conflicted_lockfile_with_selector<F>(
    content: &str,
    prefer_theirs: F,
) -> Result<ConflictedLockfileRepair, LockfileError>
where
    F: Fn(&str, &ImporterSnapshot, &ImporterSnapshot) -> bool,
{
    let split = split_git_conflict_sides(content)?;
    let ours_parsed = ValidatedLockfile::from_toml(&split.ours);
    let theirs_parsed = ValidatedLockfile::from_toml(&split.theirs);

    match (ours_parsed, theirs_parsed) {
        (Ok(ours), Ok(theirs)) => {
            let merged_lockfile = merge_validated_lockfiles(&ours, &theirs, prefer_theirs)?;
            Ok(ConflictedLockfileRepair {
                hunk_count: split.hunk_count,
                parsed_sides: 2,
                merged_lockfile,
            })
        }
        (Ok(ours), Err(_)) => Ok(ConflictedLockfileRepair {
            hunk_count: split.hunk_count,
            parsed_sides: 1,
            merged_lockfile: ours,
        }),
        (Err(_), Ok(theirs)) => Ok(ConflictedLockfileRepair {
            hunk_count: split.hunk_count,
            parsed_sides: 1,
            merged_lockfile: theirs,
        }),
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

fn merge_validated_lockfiles<F>(
    ours: &ValidatedLockfile,
    theirs: &ValidatedLockfile,
    prefer_theirs: F,
) -> Result<ValidatedLockfile, LockfileError>
where
    F: Fn(&str, &ImporterSnapshot, &ImporterSnapshot) -> bool,
{
    let ours_lf = ours.as_lockfile();
    let theirs_lf = theirs.as_lockfile();

    if !ours_lf.has_workspace_projections() && !theirs_lf.has_workspace_projections() {
        return Ok(ours.clone());
    }

    let resolver = ours_lf
        .metadata
        .resolved_with
        .as_deref()
        .or(theirs_lf.metadata.resolved_with.as_deref())
        .unwrap_or(crate::DEFAULT_RESOLVED_WITH);
    let mut merged = ValidatedLockfile::new_with_resolver(resolver);

    let mut all_importers = BTreeSet::new();
    for key in ours_lf.importers.keys() {
        all_importers.insert(key.as_str());
    }
    for key in theirs_lf.importers.keys() {
        all_importers.insert(key.as_str());
    }

    for importer in all_importers {
        let pick_theirs = match (
            ours_lf.importers.get(importer),
            theirs_lf.importers.get(importer),
        ) {
            (Some(_), None) => false,
            (None, Some(_)) => true,
            (Some(ours_snap), Some(theirs_snap)) => {
                ours_snap != theirs_snap && prefer_theirs(importer, ours_snap, theirs_snap)
            }
            (None, None) => continue,
        };
        let projected: Lockfile = if pick_theirs {
            project_side(theirs, importer)?
        } else {
            project_side(ours, importer)?
        };
        let mut standalone = ValidatedLockfile::from_toml(&projected.to_toml()?)?;
        standalone.upgrade_version()?;
        merged.absorb_importer(importer, standalone)?;
    }

    let mut runtimes = theirs_lf.runtimes.clone();
    for (kind, pin) in &ours_lf.runtimes {
        runtimes.insert(kind.clone(), pin.clone());
    }
    if !runtimes.is_empty() {
        merged.set_runtimes(runtimes);
    }

    Ok(merged)
}

fn project_side(side: &ValidatedLockfile, importer: &str) -> Result<Lockfile, LockfileError> {
    if side.as_lockfile().has_workspace_projections() {
        side.project_importer(importer)
    } else if importer == "." {
        Ok(side.as_lockfile().clone())
    } else {
        Err(LockfileError::Deserialize(format!(
            "importer {importer:?} not present in standalone lockfile side"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_two_way_and_diff3_git_conflict_markers() {
        assert!(!has_git_conflict_markers(
            "[metadata]\nlockfile-version = 16\n"
        ));
        assert!(!has_git_conflict_markers("# ===== heading =====\n"));

        let two_way = "a\n<<<<<<< HEAD\nb\n=======\nc\n>>>>>>> branch\nd\n";
        assert!(has_git_conflict_markers(two_way));
        let split = split_git_conflict_sides(two_way).unwrap();
        assert_eq!(split.hunk_count, 1);
        assert_eq!(split.ours, "a\nb\nd\n");
        assert_eq!(split.theirs, "a\nc\nd\n");

        let diff3 = "a\n<<<<<<< HEAD\nb\n||||||| base\nbase-line\n=======\nc\n>>>>>>> branch\nd\n";
        assert!(has_git_conflict_markers(diff3));
        let split3 = split_git_conflict_sides(diff3).unwrap();
        assert_eq!(split3.hunk_count, 1);
        assert_eq!(split3.ours, "a\nb\nd\n");
        assert_eq!(split3.theirs, "a\nc\nd\n");
    }

    #[test]
    fn rejects_unterminated_and_nested_conflict_markers() {
        let unterminated = "a\n<<<<<<< HEAD\nb\n=======\nc\n";
        assert!(split_git_conflict_sides(unterminated).is_err());

        let nested =
            "a\n<<<<<<< HEAD\n<<<<<<< inner\n=======\n>>>>>>> inner\n=======\nc\n>>>>>>> branch\n";
        assert!(split_git_conflict_sides(nested).is_err());
    }
}
