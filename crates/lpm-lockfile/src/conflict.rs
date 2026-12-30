//! Git merge-conflict detection and automatic two-sided repair for `lpm.lock`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::Path;
use std::sync::Arc;

use crate::error::LockfileError;
use crate::fixed_point::{
    standalone_top_level_sections, verify_artifact_consistency,
    verify_frozen_fixed_point_for_layout,
};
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
    pub conflicted_package_keys: std::collections::HashSet<String>,
}

fn strip_toml_table_brackets(line: &str) -> Option<&str> {
    let clean = strip_toml_inline_comment(line);
    if let Some(inner) = clean.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        Some(inner.trim())
    } else if let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(inner.trim())
    } else {
        None
    }
}

fn parse_first_toml_key_segment(rest: &str) -> Option<String> {
    let rest = rest.trim_start();
    if let Some(after_quote) = rest.strip_prefix('"') {
        let mut key = String::new();
        let mut escaped = false;
        for ch in after_quote.chars() {
            if escaped {
                key.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return (!key.is_empty()).then_some(key);
            } else {
                key.push(ch);
            }
        }
        None
    } else if let Some(after_quote) = rest.strip_prefix('\'') {
        let end = after_quote.find('\'')?;
        let key = &after_quote[..end];
        (!key.is_empty()).then(|| key.to_string())
    } else {
        let key = rest.split('.').next()?.trim();
        (!key.is_empty()).then(|| key.to_string())
    }
}

fn parse_workspace_package_table_key(line: &str) -> Option<String> {
    let inner = strip_toml_table_brackets(line)?;
    let rest = inner.strip_prefix("workspace-packages.")?;
    parse_first_toml_key_segment(rest)
}

fn parse_importer_table_key(line: &str) -> Option<String> {
    let inner = strip_toml_table_brackets(line)?;
    let rest = inner.strip_prefix("importers.")?;
    parse_first_toml_key_segment(rest)
}

fn collect_importer_keys_from_text(content: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for line in content.lines() {
        if let Some(key) = parse_importer_table_key(line)
            && validate_importer_path(&key).is_ok()
        {
            keys.insert(key);
        }
    }
    keys
}

fn is_any_toml_table_header(line: &str) -> bool {
    strip_toml_table_brackets(line).is_some()
}

fn is_non_empty_toml_body_line(line: &str) -> bool {
    let clean = strip_toml_inline_comment(line);
    !clean.is_empty() && !is_any_toml_table_header(clean)
}

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x100000001b3);
    }
}

#[derive(Debug, Clone)]
pub struct ConflictedLockfileRepair {
    pub hunk_count: usize,
    pub parsed_sides: usize,
    pub dropped_side_note: Option<String>,
    pub omitted_importers: Vec<String>,
    /// Importers whose snapshots differed between `ours` and `theirs` (or where
    /// one side failed to parse) and therefore must be covered by the repair
    /// install before overwriting `lpm.lock`.
    pub conflicted_importers: Vec<String>,
    pub merged_lockfile: ValidatedLockfile,
}

/// Whether a conflict-repair error is a fail-closed security or integrity
/// refusal (migrated lockfile, conflicting SRI digests, or tampered content
/// address) that must NEVER be silently bypassed by fresh resolution.
pub fn is_fatal_conflict_repair_error(error: &LockfileError) -> bool {
    let message = error.to_string();
    message.contains("migrated lockfile")
        || message.contains("conflicting ")
        || message.contains("does not match its content address")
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
    let mut conflicted_package_keys = std::collections::HashSet::new();
    let mut active_ws_pkg_key: Option<String> = None;
    let mut active_ws_pkg_conflicted = false;
    let mut ours_tail_ws_pkg_key: Option<String> = None;
    let mut ours_tail_marked = false;
    let mut theirs_tail_ws_pkg_key: Option<String> = None;
    let mut theirs_tail_marked = false;
    let mut hunk_candidate_keys: Vec<String> = Vec::new();
    let mut hunk_ours_hash: u64 = 0;
    let mut hunk_ours_len: usize = 0;
    let mut hunk_theirs_hash: u64 = 0;
    let mut hunk_theirs_len: usize = 0;

    for segment in content.split_inclusive('\n') {
        let line = segment
            .strip_suffix('\n')
            .unwrap_or(segment)
            .strip_suffix('\r')
            .unwrap_or_else(|| segment.strip_suffix('\n').unwrap_or(segment));

        match state {
            ConflictState::Outside => {
                if let Some(marker_len) = is_ours_marker(line) {
                    ours_tail_ws_pkg_key = active_ws_pkg_key.clone();
                    theirs_tail_ws_pkg_key = active_ws_pkg_key.clone();
                    ours_tail_marked = active_ws_pkg_conflicted;
                    theirs_tail_marked = active_ws_pkg_conflicted;
                    hunk_candidate_keys.clear();
                    hunk_ours_hash = 0xcbf29ce484222325;
                    hunk_ours_len = 0;
                    hunk_theirs_hash = 0xcbf29ce484222325;
                    hunk_theirs_len = 0;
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
                    if let Some(key) = parse_workspace_package_table_key(line) {
                        if active_ws_pkg_key.as_deref() != Some(key.as_str()) {
                            active_ws_pkg_conflicted = conflicted_package_keys.contains(&key);
                            active_ws_pkg_key = Some(key);
                        }
                    } else if is_any_toml_table_header(line) {
                        active_ws_pkg_key = None;
                        active_ws_pkg_conflicted = false;
                    }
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
                    fnv1a_update(&mut hunk_ours_hash, segment.as_bytes());
                    hunk_ours_len = hunk_ours_len.saturating_add(segment.len());
                    if let Some(key) = parse_workspace_package_table_key(line) {
                        if !conflicted_package_keys.contains(&key) {
                            hunk_candidate_keys.push(key.clone());
                        }
                        ours_tail_ws_pkg_key = Some(key);
                        ours_tail_marked = true;
                    } else if is_any_toml_table_header(line) {
                        ours_tail_ws_pkg_key = None;
                        ours_tail_marked = false;
                    } else if !ours_tail_marked
                        && is_non_empty_toml_body_line(line)
                        && let Some(key) = &ours_tail_ws_pkg_key
                    {
                        hunk_candidate_keys.push(key.clone());
                        ours_tail_marked = true;
                    }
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
                    let hunk_differs =
                        hunk_ours_len != hunk_theirs_len || hunk_ours_hash != hunk_theirs_hash;
                    if hunk_differs {
                        for key in hunk_candidate_keys.drain(..) {
                            conflicted_package_keys.insert(key);
                        }
                        if ours_tail_ws_pkg_key != theirs_tail_ws_pkg_key {
                            if let Some(key) = &ours_tail_ws_pkg_key {
                                conflicted_package_keys.insert(key.clone());
                            }
                            if let Some(key) = &theirs_tail_ws_pkg_key {
                                conflicted_package_keys.insert(key.clone());
                            }
                        }
                    } else {
                        hunk_candidate_keys.clear();
                    }
                    active_ws_pkg_key = theirs_tail_ws_pkg_key
                        .take()
                        .or_else(|| ours_tail_ws_pkg_key.take());
                    active_ws_pkg_conflicted = active_ws_pkg_key
                        .as_deref()
                        .is_some_and(|k| conflicted_package_keys.contains(k));
                    state = ConflictState::Outside;
                } else if is_ours_marker(line) == Some(marker_len)
                    || is_base_marker(line) == Some(marker_len)
                    || is_sep_marker(line) == Some(marker_len)
                {
                    return Err(LockfileError::Deserialize(
                        "malformed git conflict markers in lpm.lock (nested marker in theirs section)".to_string(),
                    ));
                } else {
                    fnv1a_update(&mut hunk_theirs_hash, segment.as_bytes());
                    hunk_theirs_len = hunk_theirs_len.saturating_add(segment.len());
                    if let Some(key) = parse_workspace_package_table_key(line) {
                        if !conflicted_package_keys.contains(&key) {
                            hunk_candidate_keys.push(key.clone());
                        }
                        theirs_tail_ws_pkg_key = Some(key);
                        theirs_tail_marked = true;
                    } else if is_any_toml_table_header(line) {
                        theirs_tail_ws_pkg_key = None;
                        theirs_tail_marked = false;
                    } else if !theirs_tail_marked
                        && is_non_empty_toml_body_line(line)
                        && let Some(key) = &theirs_tail_ws_pkg_key
                    {
                        hunk_candidate_keys.push(key.clone());
                        theirs_tail_marked = true;
                    }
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
        conflicted_package_keys,
    })
}

fn strip_toml_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return raw[..idx].trim(),
                _ => {}
            }
        }
    }
    raw.trim()
}

fn value_is_migrate_literal(raw_val: &str) -> bool {
    let val = strip_toml_inline_comment(raw_val);
    if matches!(
        val,
        "\"migrate\"" | "'migrate'" | "\"\"\"migrate\"\"\"" | "'''migrate'''"
    ) {
        return true;
    }
    toml::from_str::<toml::Value>(&format!("v = {val}"))
        .ok()
        .and_then(|table| {
            table
                .get("v")
                .and_then(|v| v.as_str())
                .map(|s| s == MIGRATED_LOCKFILE_RESOLVER)
        })
        .unwrap_or(false)
}

fn has_migrated_resolver_header(text: &str) -> bool {
    let mut in_metadata = false;
    for raw_line in text.lines() {
        let line = strip_toml_inline_comment(raw_line.trim());
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            let section = line[1..line.len() - 1].trim();
            in_metadata = matches!(section, "metadata" | "\"metadata\"" | "'metadata'");
            continue;
        }
        if let Some((raw_key, raw_val)) = line.split_once('=') {
            let key = raw_key.trim();
            if in_metadata
                && matches!(
                    key,
                    "resolved-with" | "\"resolved-with\"" | "'resolved-with'"
                )
                && value_is_migrate_literal(raw_val)
            {
                return true;
            }
            let normalized_dotted: String = key
                .split('.')
                .map(|seg| seg.trim().trim_matches('"').trim_matches('\''))
                .collect::<Vec<_>>()
                .join(".");
            if normalized_dotted == "metadata.resolved-with" && value_is_migrate_literal(raw_val) {
                return true;
            }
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
        conflicted_package_keys,
    } = split_git_conflict_sides(content)?;

    // Check both sides' `[metadata]` headers before parsing so a migrated side
    // that fails TOML parsing later in the file cannot be silently discarded.
    if has_migrated_resolver_header(&ours_text) || has_migrated_resolver_header(&theirs_text) {
        return Err(LockfileError::Deserialize(
            "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually or re-run `lpm migrate` to preserve migrated integrity guarantees".to_string(),
        ));
    }

    // Parse each side structurally and drop the raw TOML strings immediately
    // to avoid holding raw buffers + parsed graphs concurrently. If one side
    // fails to parse, scan its importer headers before dropping so any importer
    // unique to the damaged side is recorded in `omitted_importers`.
    let ours_raw = crate::toml_reader::deserialize_lockfile_from_toml(&ours_text);
    let ours_fallback_importers = if ours_raw.is_err() {
        collect_importer_keys_from_text(&ours_text)
    } else {
        BTreeSet::new()
    };
    drop(ours_text);
    let theirs_raw = crate::toml_reader::deserialize_lockfile_from_toml(&theirs_text);
    let theirs_fallback_importers = if theirs_raw.is_err() {
        collect_importer_keys_from_text(&theirs_text)
    } else {
        BTreeSet::new()
    };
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
            let (
                merged_lockfile,
                parsed_sides,
                dropped_side_note,
                omitted_importers,
                conflicted_importers,
            ) = merge_raw_lockfiles(ours, theirs, &conflicted_package_keys, prefer_theirs)?;
            Ok(ConflictedLockfileRepair {
                hunk_count,
                parsed_sides,
                dropped_side_note,
                omitted_importers,
                conflicted_importers,
                merged_lockfile,
            })
        }
        (Ok(ours), Err(theirs_err)) => {
            if ours.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER) {
                return Err(LockfileError::Deserialize(
                    "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually".to_string(),
                ));
            }
            let (validated, mut omitted_importers) = if ours.has_workspace_projections() {
                repair_single_workspace_side(ours, &conflicted_package_keys)?
            } else {
                (validate_single_side(ours)?, Vec::new())
            };
            let mut omitted_set: BTreeSet<String> = omitted_importers.drain(..).collect();
            for importer in theirs_fallback_importers {
                if !validated.as_lockfile().importers.contains_key(&importer) {
                    omitted_set.insert(importer);
                }
            }
            omitted_importers.extend(omitted_set);
            let conflicted_importers: Vec<String> =
                validated.as_lockfile().importers.keys().cloned().collect();
            Ok(ConflictedLockfileRepair {
                hunk_count,
                parsed_sides: 1,
                dropped_side_note: Some(format!("theirs side could not be parsed: {theirs_err}")),
                omitted_importers,
                conflicted_importers,
                merged_lockfile: validated,
            })
        }
        (Err(ours_err), Ok(theirs)) => {
            if theirs.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER) {
                return Err(LockfileError::Deserialize(
                    "cannot automatically repair a conflicted migrated lockfile (`resolved-with = \"migrate\"`); resolve the conflict manually".to_string(),
                ));
            }
            let (validated, mut omitted_importers) = if theirs.has_workspace_projections() {
                repair_single_workspace_side(theirs, &conflicted_package_keys)?
            } else {
                (validate_single_side(theirs)?, Vec::new())
            };
            let mut omitted_set: BTreeSet<String> = omitted_importers.drain(..).collect();
            for importer in ours_fallback_importers {
                if !validated.as_lockfile().importers.contains_key(&importer) {
                    omitted_set.insert(importer);
                }
            }
            omitted_importers.extend(omitted_set);
            let conflicted_importers: Vec<String> =
                validated.as_lockfile().importers.keys().cloned().collect();
            Ok(ConflictedLockfileRepair {
                hunk_count,
                parsed_sides: 1,
                dropped_side_note: Some(format!("ours side could not be parsed: {ours_err}")),
                omitted_importers,
                conflicted_importers,
                merged_lockfile: validated,
            })
        }
        (Err(ours_err), Err(theirs_err)) => Err(LockfileError::Deserialize(format!(
            "could not parse either side of conflicted lpm.lock (ours: {ours_err}; theirs: {theirs_err})"
        ))),
    }
}

/// Repair a marker-free workspace union `lpm.lock` that failed strict validation
/// after a clean 3-way git merge (for example, a mixed v16/v17 clean merge where
/// an older importer still references `sha256:` IDs for rows now keyed as v17
/// readable IDs, orphan unreachable rows, or a multiline `locked-packages` merge
/// that left one importer's dependency edges inconsistent).
///
/// Never runs on frozen installs, migrated lockfiles (`resolved-with = "migrate"`),
/// oversized lockfiles, or tampered rows (every row's content address and SRI
/// consistency are verified fail-closed). Returns `Ok(None)` when the file is
/// not a repairable workspace union lockfile or no valid importers survive.
pub fn repair_clean_merged_lockfile(
    content: &str,
) -> Result<Option<ConflictedLockfileRepair>, LockfileError> {
    if content.len() as u64 > crate::TOML_LOCKFILE_SIZE_CAP_BYTES {
        return Ok(None);
    }
    if has_git_conflict_markers(content) {
        return Ok(None);
    }
    if has_migrated_resolver_header(content) {
        return Ok(None);
    }
    let Ok(raw) = crate::toml_reader::deserialize_lockfile_from_toml(content) else {
        return Ok(None);
    };
    if !raw.has_workspace_projections()
        || !standalone_top_level_sections(&raw).is_empty()
        || raw.importers.is_empty()
        || raw.metadata.resolved_with.as_deref() == Some(MIGRATED_LOCKFILE_RESOLVER)
        || raw.metadata.lockfile_version > crate::LOCKFILE_VERSION
    {
        return Ok(None);
    }
    let empty_conflicted = std::collections::HashSet::new();
    let (merged_lockfile, omitted_importers) =
        repair_single_workspace_side(raw, &empty_conflicted)?;
    if merged_lockfile.as_lockfile().importers.is_empty() {
        return Ok(None);
    }
    Ok(Some(ConflictedLockfileRepair {
        hunk_count: 0,
        parsed_sides: 1,
        dropped_side_note: None,
        omitted_importers,
        conflicted_importers: Vec::new(),
        merged_lockfile,
    }))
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
    if side.metadata.lockfile_version > crate::LOCKFILE_VERSION {
        return Err(LockfileError::UnsupportedVersion {
            found: side.metadata.lockfile_version,
            max_supported: crate::LOCKFILE_VERSION,
        });
    }
    if side.has_workspace_projections() {
        return Ok(side);
    }
    let resolver = side
        .metadata
        .resolved_with
        .clone()
        .unwrap_or_else(|| crate::DEFAULT_RESOLVED_WITH.to_string());
    let mut union = Lockfile::new_with_resolver(&resolver);
    union.metadata.lockfile_version = side.metadata.lockfile_version;
    union.runtimes = side.runtimes.clone();
    union.absorb_importer(".", side)?;
    Ok(union)
}

fn remap_snapshot_ids(
    snap: &ImporterSnapshot,
    remap: &std::collections::HashMap<String, String>,
    combined_packages: &BTreeMap<String, LockedPackage>,
) -> Option<ImporterSnapshot> {
    if snap.locked_packages.len() > combined_packages.len() {
        return None;
    }
    // Validate existence and deduplicate borrowed canonical IDs BEFORE
    // cloning `snap` or allocating owned replacement ID strings so repeated
    // short legacy references cannot amplify into large readable IDs.
    let mut seen: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(snap.locked_packages.len());
    let mut resolved: Vec<&str> = Vec::with_capacity(snap.locked_packages.len());
    for id in &snap.locked_packages {
        let canonical = if let Some(next) = remap.get(id) {
            next.as_str()
        } else if combined_packages.contains_key(id) {
            id.as_str()
        } else {
            return None;
        };
        if !seen.insert(canonical) {
            return None;
        }
        resolved.push(canonical);
    }
    let mut cloned = snap.clone();
    if !remap.is_empty() {
        cloned.locked_packages = resolved.into_iter().map(str::to_string).collect();
    }
    Some(cloned)
}

fn try_merge_standalone_by_instance_reachability(
    primary: &Lockfile,
    secondary: &Lockfile,
) -> Option<ValidatedLockfile> {
    let target_version = primary
        .metadata
        .lockfile_version
        .min(secondary.metadata.lockfile_version);
    if primary.metadata.lockfile_version > crate::LOCKFILE_VERSION
        || secondary.metadata.lockfile_version > crate::LOCKFILE_VERSION
    {
        return None;
    }
    let mut by_instance: BTreeMap<lpm_common::PackageInstanceId, LockedPackage> = BTreeMap::new();
    for (src_ver, pkgs) in [
        (primary.metadata.lockfile_version, &primary.packages),
        (secondary.metadata.lockfile_version, &secondary.packages),
    ] {
        for pkg in pkgs {
            let instance_id = pkg.instance_id?;
            by_instance.entry(instance_id).or_insert_with(|| {
                let mut cloned = pkg.clone();
                if src_ver > target_version {
                    Lockfile::downgrade_package_to_version(&mut cloned, target_version);
                }
                cloned
            });
        }
    }
    verify_artifact_consistency(by_instance.values()).ok()?;

    // Prune to instances reachable from `primary`'s root resolutions and ambient peers.
    let mut reachable: BTreeSet<lpm_common::PackageInstanceId> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<lpm_common::PackageInstanceId> =
        std::collections::VecDeque::new();
    for res in primary.root_resolutions.values() {
        if let Some(id) = res.instance_id
            && reachable.insert(id)
        {
            queue.push_back(id);
        }
    }
    if !primary.ambient_peer_installs.is_empty() {
        for (&id, pkg) in &by_instance {
            if primary.ambient_peer_installs.contains(&pkg.name) && reachable.insert(id) {
                queue.push_back(id);
            }
        }
    }
    while let Some(id) = queue.pop_front() {
        let pkg = by_instance.get(&id)?;
        for &dep_id in pkg.dependency_targets.values() {
            if reachable.insert(dep_id) {
                queue.push_back(dep_id);
            }
        }
        for &peer_id in pkg.peer_targets.values() {
            if reachable.insert(peer_id) {
                queue.push_back(peer_id);
            }
        }
    }

    let mut merged = primary.clone();
    merged.metadata.lockfile_version = target_version;
    merged.packages = reachable
        .into_iter()
        .filter_map(|id| by_instance.remove(&id))
        .collect();
    validate_single_side(merged).ok()
}

fn candidate_snapshot_is_valid(
    snap: &ImporterSnapshot,
    combined_packages: &BTreeMap<String, LockedPackage>,
    version: u32,
    resolver: &str,
) -> bool {
    if snap.locked_packages.len() > combined_packages.len() {
        return false;
    }
    let mut single = Lockfile::new_with_resolver(resolver);
    single.metadata.lockfile_version = version;
    let mut seen_ids = std::collections::HashSet::with_capacity(snap.locked_packages.len());
    for id in &snap.locked_packages {
        if !seen_ids.insert(id.as_str()) {
            return false;
        }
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

fn ingest_workspace_package_table(
    version: u32,
    target_version: u32,
    table: &BTreeMap<String, LockedPackage>,
    conflicted_package_keys: &std::collections::HashSet<String>,
    combined_packages: &mut BTreeMap<String, LockedPackage>,
    all_remap: &mut std::collections::HashMap<String, String>,
) -> Result<(), LockfileError> {
    for (id, pkg) in table {
        let matches_declared = workspace_package_id_matches_for_version(pkg, version, id);
        if !matches_declared {
            // Only accept cross-format keys between v16 (`sha256:`) and v17
            // (readable) which share the full v3 content-address digest covering
            // instance_id, dependency_targets, peer_edges, peer_targets, and
            // optional_dependencies. Never accept legacy v10 hashes that omit
            // modern graph fields.
            let matches_fallback = if id.starts_with("sha256:") {
                version != crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES
                    && workspace_package_id_matches_for_version(
                        pkg,
                        crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES,
                        id,
                    )
            } else {
                version != crate::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS
                    && workspace_package_id_matches_for_version(
                        pkg,
                        crate::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS,
                        id,
                    )
            };
            if !matches_fallback {
                if conflicted_package_keys.contains(id) {
                    // Row was straddled/corrupted by a git conflict hunk; drop
                    // it so only importers referencing it are omitted and
                    // re-resolved while clean-text mismatches stay fatal.
                    continue;
                }
                return Err(LockfileError::Deserialize(format!(
                    "conflicted workspace package {id:?} does not match its content address"
                )));
            }
        }
        if matches_declared && version == target_version {
            combined_packages
                .entry(id.clone())
                .or_insert_with(|| pkg.clone());
        } else {
            let mut adjusted = pkg.clone();
            if target_version < crate::LOCKFILE_VERSION {
                Lockfile::downgrade_package_to_version(&mut adjusted, target_version);
            }
            let rekeyed = crate::model::workspace_package_id_for_version(&adjusted, target_version);
            if rekeyed != *id {
                all_remap.insert(id.clone(), rekeyed.clone());
            }
            combined_packages.entry(rekeyed).or_insert(adjusted);
        }
    }
    Ok(())
}

fn synthesize_cross_version_aliases<'a>(
    target_version: u32,
    importers: impl Iterator<Item = &'a ImporterSnapshot>,
    combined_packages: &BTreeMap<String, LockedPackage>,
    all_remap: &mut std::collections::HashMap<String, String>,
) {
    if target_version >= crate::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS {
        let any_legacy_sha256_ref = importers
            .flat_map(|snap| snap.locked_packages.iter())
            .any(|id| id.starts_with("sha256:"));
        if any_legacy_sha256_ref {
            for (id, pkg) in combined_packages {
                if !id.starts_with("sha256:") {
                    let v16_id = crate::model::workspace_package_id_for_version(
                        pkg,
                        crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES,
                    );
                    all_remap.entry(v16_id).or_insert_with(|| id.clone());
                }
            }
        }
    } else if target_version >= crate::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        let any_readable_ref = importers
            .flat_map(|snap| snap.locked_packages.iter())
            .any(|id| !id.starts_with("sha256:"));
        if any_readable_ref {
            for (id, pkg) in combined_packages {
                if id.starts_with("sha256:") {
                    let v17_id = crate::model::workspace_package_id_for_version(
                        pkg,
                        crate::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS,
                    );
                    all_remap.entry(v17_id).or_insert_with(|| id.clone());
                }
            }
        }
    }
}

fn repair_single_workspace_side(
    raw: Lockfile,
    conflicted_package_keys: &std::collections::HashSet<String>,
) -> Result<(ValidatedLockfile, Vec<String>), LockfileError> {
    if raw.metadata.lockfile_version > crate::LOCKFILE_VERSION {
        return Err(LockfileError::UnsupportedVersion {
            found: raw.metadata.lockfile_version,
            max_supported: crate::LOCKFILE_VERSION,
        });
    }
    let mixed_sections = standalone_top_level_sections(&raw);
    if !mixed_sections.is_empty() {
        return Err(LockfileError::Deserialize(format!(
            "workspace union lockfile cannot contain standalone top-level section(s) {}",
            mixed_sections.join(", ")
        )));
    }

    let target_version = raw
        .metadata
        .lockfile_version
        .max(LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS);
    let mut combined_packages: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut all_remap: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    ingest_workspace_package_table(
        raw.metadata.lockfile_version,
        target_version,
        &raw.workspace_packages,
        conflicted_package_keys,
        &mut combined_packages,
        &mut all_remap,
    )?;
    synthesize_cross_version_aliases(
        target_version,
        raw.importers.values(),
        &combined_packages,
        &mut all_remap,
    );
    verify_artifact_consistency(combined_packages.values())?;

    let resolver = raw
        .metadata
        .resolved_with
        .as_deref()
        .unwrap_or(crate::DEFAULT_RESOLVED_WITH);
    let mut merged = Lockfile::new_with_resolver(resolver);
    merged.metadata.lockfile_version = target_version;

    let mut omitted_importers = Vec::new();
    for (importer, snap) in &raw.importers {
        validate_importer_path(importer)?;
        let candidate = remap_snapshot_ids(snap, &all_remap, &combined_packages).filter(|s| {
            candidate_snapshot_is_valid(s, &combined_packages, target_version, resolver)
        });
        let Some(valid_snap) = candidate else {
            omitted_importers.push(importer.clone());
            continue;
        };
        for id in &valid_snap.locked_packages {
            if let Some(pkg) = combined_packages.get(id) {
                merged
                    .workspace_packages
                    .entry(id.clone())
                    .or_insert_with(|| pkg.clone());
            }
        }
        merged.importers.insert(importer.clone(), valid_snap);
    }

    if !raw.runtimes.is_empty() {
        merged.runtimes = raw.runtimes;
    }

    let validated = Lockfile::validate_deserialized(merged)?;
    verify_frozen_fixed_point_for_layout(&validated, Some(true))?;
    Ok((ValidatedLockfile(Arc::new(validated)), omitted_importers))
}

fn collect_reachable_packages_from_standalone<'a>(
    side: &'a Lockfile,
    seed_roots: &[&crate::model::LockedRootResolution],
) -> Vec<&'a LockedPackage> {
    use std::collections::{HashMap, HashSet, VecDeque};

    let mut by_instance: HashMap<lpm_common::PackageInstanceId, usize> = HashMap::new();
    let mut by_name_ver: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for (idx, pkg) in side.packages.iter().enumerate() {
        if let Some(id) = pkg.instance_id {
            by_instance.insert(id, idx);
        }
        by_name_ver
            .entry((pkg.name.as_str(), pkg.version.as_str()))
            .or_default()
            .push(idx);
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for root in seed_roots {
        if let Some(id) = root.instance_id
            && let Some(&idx) = by_instance.get(&id)
        {
            if visited.insert(idx) {
                queue.push_back(idx);
            }
        } else if let Some(indices) =
            by_name_ver.get(&(root.package.as_str(), root.version.as_str()))
        {
            for &idx in indices {
                if side.packages[idx].source == root.source && visited.insert(idx) {
                    queue.push_back(idx);
                }
            }
        }
    }

    while let Some(idx) = queue.pop_front() {
        let pkg = &side.packages[idx];
        for target_id in pkg
            .dependency_targets
            .values()
            .chain(pkg.peer_targets.values())
        {
            if let Some(&child_idx) = by_instance.get(target_id)
                && visited.insert(child_idx)
            {
                queue.push_back(child_idx);
            }
        }
        for dep_entry in &pkg.dependencies {
            let (local, target_spec) = dep_entry
                .split_once('=')
                .map_or((None, dep_entry.as_str()), |(l, r)| (Some(l), r));
            if let Some((target_name, ver)) = target_spec.rsplit_once('@') {
                let local_key = local.unwrap_or(target_name);
                if pkg.dependency_targets.contains_key(local_key) {
                    continue;
                }
                if let Some(indices) = by_name_ver.get(&(target_name, ver)) {
                    for &child_idx in indices {
                        if visited.insert(child_idx) {
                            queue.push_back(child_idx);
                        }
                    }
                }
            }
        }
        for peer in &pkg.peer_edges {
            if pkg.peer_targets.contains_key(&peer.local_name) {
                continue;
            }
            if let Some(indices) =
                by_name_ver.get(&(peer.target_name.as_str(), peer.target_version.as_str()))
            {
                for &child_idx in indices {
                    if visited.insert(child_idx) {
                        queue.push_back(child_idx);
                    }
                }
            }
        }
        for peer_entry in &pkg.peers {
            if let Some((target_name, ver)) = peer_entry.rsplit_once('@') {
                if pkg.peer_targets.contains_key(target_name) {
                    continue;
                }
                if let Some(indices) = by_name_ver.get(&(target_name, ver)) {
                    for &child_idx in indices {
                        if visited.insert(child_idx) {
                            queue.push_back(child_idx);
                        }
                    }
                }
            }
        }
    }

    let mut out: Vec<&LockedPackage> = visited.into_iter().map(|i| &side.packages[i]).collect();
    out.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.instance_id.cmp(&b.instance_id))
    });
    out
}

fn try_merge_standalone_non_conflicting_pins(
    primary: &Lockfile,
    secondary: &Lockfile,
) -> Option<ValidatedLockfile> {
    if primary.metadata.lockfile_version != secondary.metadata.lockfile_version {
        return None;
    }
    let added_roots: Vec<(&String, &crate::model::LockedRootResolution)> = secondary
        .root_resolutions
        .iter()
        .filter(|(local, _)| !primary.root_resolutions.contains_key(*local))
        .collect();
    if added_roots.is_empty() {
        return None;
    }

    let mut merged = primary.clone();
    let seed_roots: Vec<&crate::model::LockedRootResolution> =
        added_roots.iter().map(|(_, res)| *res).collect();
    for (local, res) in &added_roots {
        merged
            .root_resolutions
            .insert((*local).clone(), (*res).clone());
        if let Some(alias) = secondary.root_aliases.get(*local) {
            merged
                .root_aliases
                .entry((*local).clone())
                .or_insert_with(|| alias.clone());
        }
    }
    if let (Some(merged_imp), Some(sec_imp)) =
        (merged.importers.get_mut("."), secondary.importers.get("."))
    {
        for (local, _) in &added_roots {
            if let Some(spec) = sec_imp.dependencies.get(*local) {
                merged_imp
                    .dependencies
                    .entry((*local).clone())
                    .or_insert_with(|| spec.clone());
            }
            if let Some(spec) = sec_imp.dev_dependencies.get(*local) {
                merged_imp
                    .dev_dependencies
                    .entry((*local).clone())
                    .or_insert_with(|| spec.clone());
            }
            if let Some(spec) = sec_imp.optional_dependencies.get(*local) {
                merged_imp
                    .optional_dependencies
                    .entry((*local).clone())
                    .or_insert_with(|| spec.clone());
            }
            if let Some(spec) = sec_imp.peer_dependencies.get(*local) {
                merged_imp
                    .peer_dependencies
                    .entry((*local).clone())
                    .or_insert_with(|| spec.clone());
            }
        }
    }
    for (cat_name, sec_entries) in &secondary.catalogs {
        for (pkg, entry) in sec_entries {
            if added_roots
                .iter()
                .any(|(local, res)| *local == pkg || res.package == *pkg)
            {
                merged
                    .catalogs
                    .entry(cat_name.clone())
                    .or_default()
                    .entry(pkg.clone())
                    .or_insert_with(|| entry.clone());
            }
        }
    }

    let reachable = collect_reachable_packages_from_standalone(secondary, &seed_roots);
    let mut existing_instance_ids: std::collections::HashSet<lpm_common::PackageInstanceId> =
        merged
            .packages
            .iter()
            .filter_map(|p| p.instance_id)
            .collect();
    let mut existing_legacy_coords: std::collections::HashSet<(String, String, Option<String>)> =
        merged
            .packages
            .iter()
            .filter(|p| p.instance_id.is_none())
            .map(|p| (p.name.clone(), p.version.clone(), p.source.clone()))
            .collect();
    for pkg in reachable {
        let inserted = if let Some(id) = pkg.instance_id {
            existing_instance_ids.insert(id)
        } else {
            existing_legacy_coords.insert((
                pkg.name.clone(),
                pkg.version.clone(),
                pkg.source.clone(),
            ))
        };
        if inserted {
            merged.packages.push(pkg.clone());
        }
    }
    merged.packages.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.instance_id.cmp(&b.instance_id))
    });
    validate_single_side(merged).ok()
}

fn try_merge_workspace_importer_snapshots(
    primary: &ImporterSnapshot,
    secondary: &ImporterSnapshot,
    combined_packages: &BTreeMap<String, LockedPackage>,
    target_version: u32,
    resolver: &str,
) -> Option<ImporterSnapshot> {
    let added_roots: Vec<(&String, &crate::model::LockedRootResolution)> = secondary
        .root_resolutions
        .iter()
        .filter(|(local, _)| !primary.root_resolutions.contains_key(*local))
        .collect();
    if added_roots.is_empty() {
        return None;
    }

    let mut merged = primary.clone();
    let mut existing_ids: BTreeSet<String> = merged.locked_packages.iter().cloned().collect();
    let mut by_instance: std::collections::HashMap<lpm_common::PackageInstanceId, &String> =
        std::collections::HashMap::new();
    let mut by_name_ver: std::collections::HashMap<(&str, &str), Vec<&String>> =
        std::collections::HashMap::new();
    for id in &secondary.locked_packages {
        if let Some(pkg) = combined_packages.get(id) {
            if let Some(inst) = pkg.instance_id {
                by_instance.insert(inst, id);
            }
            by_name_ver
                .entry((pkg.name.as_str(), pkg.version.as_str()))
                .or_default()
                .push(id);
        }
    }

    let mut queue = std::collections::VecDeque::new();
    for (local, res) in &added_roots {
        merged
            .root_resolutions
            .insert((*local).clone(), (*res).clone());
        if let Some(alias) = secondary.root_aliases.get(*local) {
            merged
                .root_aliases
                .entry((*local).clone())
                .or_insert_with(|| alias.clone());
        }
        if let Some(spec) = secondary.dependencies.get(*local) {
            merged
                .dependencies
                .entry((*local).clone())
                .or_insert_with(|| spec.clone());
        }
        if let Some(spec) = secondary.dev_dependencies.get(*local) {
            merged
                .dev_dependencies
                .entry((*local).clone())
                .or_insert_with(|| spec.clone());
        }
        if let Some(spec) = secondary.optional_dependencies.get(*local) {
            merged
                .optional_dependencies
                .entry((*local).clone())
                .or_insert_with(|| spec.clone());
        }
        if let Some(spec) = secondary.peer_dependencies.get(*local) {
            merged
                .peer_dependencies
                .entry((*local).clone())
                .or_insert_with(|| spec.clone());
        }
        if let Some(inst) = res.instance_id
            && let Some(&pkg_id) = by_instance.get(&inst)
        {
            if existing_ids.insert(pkg_id.clone()) {
                queue.push_back(pkg_id.clone());
            }
        } else if let Some(ids) = by_name_ver.get(&(res.package.as_str(), res.version.as_str())) {
            for &pkg_id in ids {
                if combined_packages
                    .get(pkg_id)
                    .is_some_and(|p| p.source == res.source)
                    && existing_ids.insert(pkg_id.clone())
                {
                    queue.push_back(pkg_id.clone());
                }
            }
        }
    }
    for (cat_name, sec_entries) in &secondary.catalog_resolutions {
        for (pkg, entry) in sec_entries {
            if added_roots
                .iter()
                .any(|(local, res)| *local == pkg || res.package == *pkg)
            {
                merged
                    .catalog_resolutions
                    .entry(cat_name.clone())
                    .or_default()
                    .entry(pkg.clone())
                    .or_insert_with(|| entry.clone());
            }
        }
    }

    while let Some(pkg_id) = queue.pop_front() {
        let Some(pkg) = combined_packages.get(&pkg_id) else {
            continue;
        };
        for target_id in pkg
            .dependency_targets
            .values()
            .chain(pkg.peer_targets.values())
        {
            if let Some(&child_id) = by_instance.get(target_id)
                && existing_ids.insert(child_id.clone())
            {
                queue.push_back(child_id.clone());
            }
        }
        for dep_entry in &pkg.dependencies {
            let (local, target_spec) = dep_entry
                .split_once('=')
                .map_or((None, dep_entry.as_str()), |(l, r)| (Some(l), r));
            if let Some((target_name, ver)) = target_spec.rsplit_once('@') {
                let local_key = local.unwrap_or(target_name);
                if pkg.dependency_targets.contains_key(local_key) {
                    continue;
                }
                if let Some(ids) = by_name_ver.get(&(target_name, ver)) {
                    for &child_id in ids {
                        if existing_ids.insert(child_id.clone()) {
                            queue.push_back(child_id.clone());
                        }
                    }
                }
            }
        }
        for peer in &pkg.peer_edges {
            if pkg.peer_targets.contains_key(&peer.local_name) {
                continue;
            }
            if let Some(ids) =
                by_name_ver.get(&(peer.target_name.as_str(), peer.target_version.as_str()))
            {
                for &child_id in ids {
                    if existing_ids.insert(child_id.clone()) {
                        queue.push_back(child_id.clone());
                    }
                }
            }
        }
        for peer_entry in &pkg.peers {
            if let Some((target_name, ver)) = peer_entry.rsplit_once('@') {
                if pkg.peer_targets.contains_key(target_name) {
                    continue;
                }
                if let Some(ids) = by_name_ver.get(&(target_name, ver)) {
                    for &child_id in ids {
                        if existing_ids.insert(child_id.clone()) {
                            queue.push_back(child_id.clone());
                        }
                    }
                }
            }
        }
    }

    merged.locked_packages = existing_ids.into_iter().collect();
    candidate_snapshot_is_valid(&merged, combined_packages, target_version, resolver)
        .then_some(merged)
}

type MergedRawLockfile = (
    ValidatedLockfile,
    usize,
    Option<String>,
    Vec<String>,
    Vec<String>,
);

fn merge_raw_lockfiles<F>(
    ours: Lockfile,
    theirs: Lockfile,
    conflicted_package_keys: &std::collections::HashSet<String>,
    prefer_theirs: F,
) -> Result<MergedRawLockfile, LockfileError>
where
    F: Fn(&str, &ImporterSnapshot, &ImporterSnapshot) -> bool,
{
    if ours.metadata.lockfile_version > crate::LOCKFILE_VERSION {
        return Err(LockfileError::UnsupportedVersion {
            found: ours.metadata.lockfile_version,
            max_supported: crate::LOCKFILE_VERSION,
        });
    }
    if theirs.metadata.lockfile_version > crate::LOCKFILE_VERSION {
        return Err(LockfileError::UnsupportedVersion {
            found: theirs.metadata.lockfile_version,
            max_supported: crate::LOCKFILE_VERSION,
        });
    }

    let ours_ws = ours.has_workspace_projections();
    let theirs_ws = theirs.has_workspace_projections();

    if !ours_ws && !theirs_ws {
        // Cross-check integrity consistency across both standalone sides so
        // standalone and workspace paths apply the same fail-closed SRI guard.
        verify_artifact_consistency(ours.packages.iter().chain(theirs.packages.iter()))?;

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
        let first_clone_for_merge = first.clone();
        let second_clone_for_merge = second.clone();
        return match validate_single_side(first) {
            Ok(valid) => {
                if let Some(merged_both) = try_merge_standalone_non_conflicting_pins(
                    valid.as_lockfile(),
                    &second_clone_for_merge,
                ) {
                    return Ok((
                        merged_both,
                        2,
                        Some(format!(
                            "merged non-conflicting pins from both sides (preferred {first_label} on conflicts)"
                        )),
                        Vec::new(),
                        Vec::new(),
                    ));
                }
                Ok((
                    valid,
                    1,
                    Some(format!("kept {first_label} side for standalone lockfile")),
                    Vec::new(),
                    Vec::new(),
                ))
            }
            Err(first_err) => match validate_single_side(second) {
                Ok(valid) => Ok((
                    valid,
                    1,
                    Some(format!(
                        "kept {second_label} side ({first_label} failed validation: {first_err})"
                    )),
                    Vec::new(),
                    Vec::new(),
                )),
                Err(second_err) => {
                    if let Some(recombined) = try_merge_standalone_by_instance_reachability(
                        &first_clone_for_merge,
                        &second_clone_for_merge,
                    ) {
                        return Ok((
                            recombined,
                            2,
                            Some(format!(
                                "recombined {first_label} roots with package rows from both sides"
                            )),
                            Vec::new(),
                            Vec::new(),
                        ));
                    }
                    if let Some(recombined) = try_merge_standalone_by_instance_reachability(
                        &second_clone_for_merge,
                        &first_clone_for_merge,
                    ) {
                        return Ok((
                            recombined,
                            2,
                            Some(format!(
                                "recombined {second_label} roots with package rows from both sides"
                            )),
                            Vec::new(),
                            Vec::new(),
                        ));
                    }
                    Err(LockfileError::Deserialize(format!(
                        "neither standalone conflict side validated ({first_label}: {first_err}; {second_label}: {second_err})"
                    )))
                }
            },
        };
    }

    for (is_ws, side) in [(ours_ws, &ours), (theirs_ws, &theirs)] {
        if is_ws {
            let mixed_sections = standalone_top_level_sections(side);
            if !mixed_sections.is_empty() {
                return Err(LockfileError::Deserialize(format!(
                    "workspace union lockfile cannot contain standalone top-level section(s) {}",
                    mixed_sections.join(", ")
                )));
            }
        }
    }

    // Normalize any standalone side into a workspace union so mixed
    // standalone+workspace conflicts preserve root pins instead of dropping them.
    let ours = normalize_to_workspace_union(ours)?;
    let theirs = normalize_to_workspace_union(theirs)?;

    // Use the LOWER schema version across sides (matching `absorb_importer`)
    // and downgrade newer rows rather than silently claiming older v13/v14
    // rows satisfy v14 libc-verification or v15 optional-edge invariants.
    let target_version = ours
        .metadata
        .lockfile_version
        .min(theirs.metadata.lockfile_version)
        .max(LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS);

    let mut combined_packages: BTreeMap<String, LockedPackage> = BTreeMap::new();
    // Unified remap across both sides so importers whose `locked-packages`
    // array mixes v16 `sha256:` and v17 readable keys after a 3-way git merge
    // resolve cleanly into `target_version`.
    let mut all_remap: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    ingest_workspace_package_table(
        ours.metadata.lockfile_version,
        target_version,
        &ours.workspace_packages,
        conflicted_package_keys,
        &mut combined_packages,
        &mut all_remap,
    )?;
    ingest_workspace_package_table(
        theirs.metadata.lockfile_version,
        target_version,
        &theirs.workspace_packages,
        conflicted_package_keys,
        &mut combined_packages,
        &mut all_remap,
    )?;

    synthesize_cross_version_aliases(
        target_version,
        ours.importers.values().chain(theirs.importers.values()),
        &combined_packages,
        &mut all_remap,
    );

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

    let mut omitted_importers = Vec::new();
    let mut conflicted_importers = Vec::new();
    for importer in all_importers {
        validate_importer_path(&importer)?;
        let ours_remapped = ours
            .importers
            .get(&importer)
            .and_then(|snap| remap_snapshot_ids(snap, &all_remap, &combined_packages));
        let theirs_remapped = theirs
            .importers
            .get(&importer)
            .and_then(|snap| remap_snapshot_ids(snap, &all_remap, &combined_packages));

        let chosen_snap = if ours_remapped.is_some() && ours_remapped == theirs_remapped {
            // Identical on both sides: validate once instead of twice.
            ours_remapped.filter(|snap| {
                candidate_snapshot_is_valid(snap, &combined_packages, target_version, resolver)
            })
        } else {
            let ours_candidate = ours_remapped.filter(|snap| {
                candidate_snapshot_is_valid(snap, &combined_packages, target_version, resolver)
            });
            let theirs_candidate = theirs_remapped.filter(|snap| {
                candidate_snapshot_is_valid(snap, &combined_packages, target_version, resolver)
            });
            match (ours_candidate, theirs_candidate) {
                (Some(o), None) => {
                    if theirs.importers.contains_key(&importer) {
                        conflicted_importers.push(importer.clone());
                    }
                    Some(o)
                }
                (None, Some(t)) => {
                    if ours.importers.contains_key(&importer) {
                        conflicted_importers.push(importer.clone());
                    }
                    Some(t)
                }
                (Some(o), Some(t)) => {
                    if o != t {
                        conflicted_importers.push(importer.clone());
                        let (primary, secondary) = if prefer_theirs(&importer, &o, &t) {
                            (t, o)
                        } else {
                            (o, t)
                        };
                        Some(
                            try_merge_workspace_importer_snapshots(
                                &primary,
                                &secondary,
                                &combined_packages,
                                target_version,
                                resolver,
                            )
                            .unwrap_or(primary),
                        )
                    } else {
                        Some(o)
                    }
                }
                (None, None) => None,
            }
        };

        let Some(snap) = chosen_snap else {
            // Importer was damaged on both sides (e.g., partial hunk inside its
            // own table); omit only this importer and report it to the caller.
            omitted_importers.push(importer);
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
    Ok((
        ValidatedLockfile(Arc::new(validated)),
        2,
        None,
        omitted_importers,
        conflicted_importers,
    ))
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
        // v16 single-line `locked-packages` produces a hybrid conflict when
        // `dependencies` and `root-resolutions` merge cleanly around `shared`.
        base.set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();

        let mut ours_a = standalone_with(&[("shared", "1.0.0", 'A'), ("alpha", "1.0.0", 'B')]);
        ours_a.metadata.lockfile_version = crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES;
        let mut ours = base.clone();
        ours.absorb_importer("packages/a", ours_a).unwrap();

        let mut theirs_a = standalone_with(&[("shared", "1.0.0", 'A'), ("zulu", "1.0.0", 'C')]);
        theirs_a.metadata.lockfile_version = crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES;
        let mut theirs = base.clone();
        theirs.absorb_importer("packages/a", theirs_a).unwrap();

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
        assert!(
            repaired
                .omitted_importers
                .contains(&"packages/a".to_string()),
            "expected omitted_importers to name packages/a, got {:?}",
            repaired.omitted_importers
        );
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
        let err = repair_conflicted_lockfile(&conflicted).unwrap_err();
        assert!(is_fatal_conflict_repair_error(&err));
        assert!(err.to_string().contains("migrated lockfile"), "{err}");
    }

    #[test]
    fn cross_version_workspace_conflict_keeps_lower_schema_version_and_does_not_promote_older_rows()
    {
        let mut ours_v14 = Lockfile::new();
        ours_v14
            .absorb_importer("packages/a", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        ours_v14.metadata.lockfile_version = 14;
        // Re-key ours rows at v14 so ours is a genuine v14 lockfile.
        let v14_pkgs: BTreeMap<String, LockedPackage> = ours_v14
            .workspace_packages
            .values()
            .map(|p| {
                let mut p = p.clone();
                Lockfile::downgrade_package_to_version(&mut p, 14);
                (crate::model::workspace_package_id_for_version(&p, 14), p)
            })
            .collect();
        let v14_ids: Vec<String> = v14_pkgs.keys().cloned().collect();
        ours_v14.workspace_packages = v14_pkgs;
        ours_v14
            .importers
            .get_mut("packages/a")
            .unwrap()
            .locked_packages = v14_ids;

        let mut theirs_v16 = Lockfile::new();
        theirs_v16
            .absorb_importer("packages/b", standalone_with(&[("beta", "1.0.0", 'B')]))
            .unwrap();
        assert_eq!(
            theirs_v16.metadata.lockfile_version,
            crate::LOCKFILE_VERSION
        );

        let conflicted = format!(
            "<<<<<<< HEAD\n{}=======\n{}>>>>>>> branch\n",
            ours_v14.to_toml().unwrap(),
            theirs_v16.to_toml().unwrap()
        );
        let repaired = repair_conflicted_lockfile(&conflicted)
            .expect("cross-version v14+v16 conflict must repair cleanly");
        let lf = repaired.merged_lockfile.as_lockfile();
        assert_eq!(
            lf.metadata.lockfile_version, 14,
            "cross-version repair must keep the lower version instead of promoting v14 rows"
        );
        assert!(lf.importers.contains_key("packages/a"));
        assert!(lf.importers.contains_key("packages/b"));
    }

    #[test]
    fn v17_parallel_disjoint_member_additions_merge_with_zero_git_conflict_markers() {
        let mut base = Lockfile::new();
        base.absorb_importer("packages/a", standalone_with(&[("anchor-a", "1.0.0", 'A')]))
            .unwrap();
        base.absorb_importer("packages/m", standalone_with(&[("mid-m", "1.0.0", 'M')]))
            .unwrap();
        base.absorb_importer("packages/z", standalone_with(&[("mid-z", "1.0.0", 'Z')]))
            .unwrap();

        let mut ours = base.clone();
        ours.absorb_importer(
            "packages/a",
            standalone_with(&[("anchor-a", "1.0.0", 'A'), ("beta", "1.0.0", 'B')]),
        )
        .unwrap();

        let mut theirs = base.clone();
        theirs
            .absorb_importer(
                "packages/z",
                standalone_with(&[("mid-z", "1.0.0", 'Z'), ("zulu", "1.0.0", 'C')]),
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
        assert!(
            output.status.success(),
            "expected clean 3-way git merge on v17 lockfile, got:\n{merged_text}"
        );
        assert!(!has_git_conflict_markers(&merged_text));
        let validated = crate::ValidatedLockfile::from_toml(&merged_text)
            .expect("cleanly merged v17 lockfile must validate");
        crate::verify_frozen_fixed_point_for_layout(validated.as_lockfile(), Some(true))
            .expect("cleanly merged v17 lockfile must satisfy frozen fixed-point check");
        assert_eq!(validated.as_lockfile().workspace_packages.len(), 5);
    }

    #[test]
    fn mixed_v16_and_v17_git_merge_file_conflict_repairs_into_valid_v17_union() {
        let mut base = Lockfile::new();
        base.absorb_importer("packages/a", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        base.absorb_importer("packages/b", standalone_with(&[("bravo", "1.0.0", 'B')]))
            .unwrap();
        base.set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();

        // `ours` upgrades to v17 and adds `charlie` to packages/a.
        let mut ours = base.clone();
        ours.upgrade_version().unwrap();
        ours.replace_importer(
            "packages/a",
            standalone_with(&[("alpha", "1.0.0", 'A'), ("charlie", "1.0.0", 'C')]),
        )
        .unwrap();

        // `theirs` stays on v16 and adds `delta` to packages/b.
        let mut theirs = base.clone();
        let mut theirs_b = standalone_with(&[("bravo", "1.0.0", 'B'), ("delta", "1.0.0", 'D')]);
        theirs_b
            .set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();
        theirs.replace_importer("packages/b", theirs_b).unwrap();
        assert_eq!(
            theirs.metadata.lockfile_version,
            crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES
        );

        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("base.lock");
        let ours_path = dir.path().join("ours.lock");
        let theirs_path = dir.path().join("theirs.lock");
        std::fs::write(&base_path, base.to_toml().unwrap()).unwrap();
        std::fs::write(&ours_path, ours.to_toml().unwrap()).unwrap();
        std::fs::write(&theirs_path, theirs.to_toml().unwrap()).unwrap();

        let output = std::process::Command::new("git")
            .args(["merge-file", "-p"])
            .arg(&ours_path)
            .arg(&base_path)
            .arg(&theirs_path)
            .output()
            .expect("git merge-file must run");
        let merged_text = String::from_utf8(output.stdout).unwrap();
        assert!(
            has_git_conflict_markers(&merged_text),
            "expected git merge-file conflict between v17 ours and v16 theirs:\n{merged_text}"
        );

        let repaired =
            repair_conflicted_lockfile_with_selector(&merged_text, |imp, _, _| imp == "packages/b")
                .expect("mixed v16/v17 git conflict must repair cleanly");
        let lf = repaired.merged_lockfile.as_lockfile();
        assert_eq!(lf.metadata.lockfile_version, crate::LOCKFILE_VERSION);
        assert!(lf.importers.contains_key("packages/a"));
        assert!(lf.importers.contains_key("packages/b"));
        let names: BTreeSet<&str> = lf
            .workspace_packages
            .values()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from(["alpha", "bravo", "charlie", "delta"])
        );
        assert!(
            repaired.omitted_importers.is_empty(),
            "unexpected omitted importers: {:?}",
            repaired.omitted_importers
        );
    }

    #[test]
    fn mixed_v16_and_v17_three_importer_conflict_and_clean_merge_both_preserve_all_importers() {
        let mut base = Lockfile::new();
        base.absorb_importer("packages/a", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        base.absorb_importer("packages/m", standalone_with(&[("mid", "1.0.0", 'M')]))
            .unwrap();
        base.absorb_importer("packages/z", standalone_with(&[("zulu", "1.0.0", 'Z')]))
            .unwrap();
        base.set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();

        // Case 1: conflicted merge where unchanged base `zulu` header is cleanly renamed to v17.
        let mut ours = base.clone();
        ours.upgrade_version().unwrap();
        ours.replace_importer(
            "packages/a",
            standalone_with(&[("alpha", "1.0.0", 'A'), ("beta", "1.0.0", 'B')]),
        )
        .unwrap();

        let mut theirs = base.clone();
        let mut theirs_z = standalone_with(&[("zulu", "1.0.0", 'Z'), ("yankee", "1.0.0", 'Y')]);
        theirs_z
            .set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();
        theirs.replace_importer("packages/z", theirs_z).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("base.lock");
        let ours_path = dir.path().join("ours.lock");
        let theirs_path = dir.path().join("theirs.lock");
        std::fs::write(&base_path, base.to_toml().unwrap()).unwrap();
        std::fs::write(&ours_path, ours.to_toml().unwrap()).unwrap();
        std::fs::write(&theirs_path, theirs.to_toml().unwrap()).unwrap();

        let output = std::process::Command::new("git")
            .args(["merge-file", "-p"])
            .arg(&ours_path)
            .arg(&base_path)
            .arg(&theirs_path)
            .output()
            .expect("git merge-file must run");
        let merged_text = String::from_utf8(output.stdout).unwrap();
        let repaired = if has_git_conflict_markers(&merged_text) {
            repair_conflicted_lockfile_with_selector(&merged_text, |imp, _, _| imp == "packages/z")
                .expect("3-importer v16/v17 conflict must repair cleanly")
        } else {
            repair_clean_merged_lockfile(&merged_text)
                .expect("clean merge repair must succeed")
                .expect("clean merge must return repaired lockfile")
        };
        assert!(
            repaired.omitted_importers.is_empty(),
            "all 3 importers must survive without omission: {:?}",
            repaired.omitted_importers
        );
        let lf = repaired.merged_lockfile.as_lockfile();
        assert!(lf.importers.contains_key("packages/a"));
        assert!(lf.importers.contains_key("packages/m"));
        assert!(lf.importers.contains_key("packages/z"));

        // Case 2: clean 0-marker merge where `theirs` adds a new v16 importer
        // referencing an already-locked `alpha` row whose header `ours` upgraded to v17.
        let mut theirs_clean = base.clone();
        let mut new_member = standalone_with(&[("alpha", "1.0.0", 'A')]);
        new_member
            .set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();
        theirs_clean
            .absorb_importer("packages/n", new_member)
            .unwrap();
        let theirs_clean_path = dir.path().join("theirs-clean.lock");
        std::fs::write(&theirs_clean_path, theirs_clean.to_toml().unwrap()).unwrap();

        let clean_out = std::process::Command::new("git")
            .args(["merge-file", "-p"])
            .arg(&ours_path)
            .arg(&base_path)
            .arg(&theirs_clean_path)
            .output()
            .expect("git merge-file must run");
        let clean_text = String::from_utf8(clean_out.stdout).unwrap();
        assert!(
            !has_git_conflict_markers(&clean_text),
            "expected clean 0-marker merge:\n{clean_text}"
        );
        assert!(
            ValidatedLockfile::from_toml(&clean_text).is_err(),
            "frozen validation must still reject un-remapped sha256: refs in v17 lockfile"
        );
        let clean_repaired = repair_clean_merged_lockfile(&clean_text)
            .expect("clean mixed v16/v17 merge must repair without error")
            .expect("clean mixed v16/v17 merge must yield repaired lockfile");
        assert!(
            clean_repaired.omitted_importers.is_empty(),
            "new importer packages/n must be remapped cleanly: {:?}",
            clean_repaired.omitted_importers
        );
        assert!(
            clean_repaired
                .merged_lockfile
                .as_lockfile()
                .importers
                .contains_key("packages/n")
        );
    }

    #[test]
    fn clean_repair_maps_reverse_v17_references_into_v16_workspace_union() {
        let mut v16_union = Lockfile::new();
        v16_union
            .set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();
        let mut a16 = standalone_with(&[("alpha", "1.0.0", 'A')]);
        a16.set_lockfile_version(crate::LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .unwrap();
        v16_union.absorb_importer("packages/a", a16).unwrap();
        let mut v17_union = v16_union.clone();
        v17_union
            .set_lockfile_version(crate::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS)
            .unwrap();
        let v16_alpha_id = v16_union.workspace_packages.keys().next().unwrap().clone();
        let v17_alpha_id = v17_union.workspace_packages.keys().next().unwrap().clone();
        let mut z_union = v16_union.clone();
        let z_snap = v16_union.importers["packages/a"].clone();
        z_union.importers.insert("packages/z".to_string(), z_snap);
        let base_toml = z_union.to_toml().unwrap();
        let z_section_start = base_toml.find("[importers.\"packages/z\"]").unwrap();
        let (head, tail) = base_toml.split_at(z_section_start);
        let reverse_toml = format!("{head}{}", tail.replacen(&v16_alpha_id, &v17_alpha_id, 1));
        assert!(reverse_toml.contains(&v17_alpha_id));
        let reverse_repaired = repair_clean_merged_lockfile(&reverse_toml)
            .expect("reverse v17->v16 clean repair must succeed")
            .expect("reverse v17->v16 must produce repaired lockfile");
        assert!(
            reverse_repaired.omitted_importers.is_empty(),
            "packages/z must be remapped to v16 sha256 id: {:?}",
            reverse_repaired.omitted_importers
        );
        assert!(
            reverse_repaired
                .merged_lockfile
                .as_lockfile()
                .importers
                .contains_key("packages/z")
        );
    }

    #[test]
    fn workspace_repair_rejects_standalone_top_level_sections_on_clean_and_single_side_paths() {
        let mut v17_union = Lockfile::new();
        v17_union
            .absorb_importer("packages/a", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        let base = v17_union.to_toml().unwrap();

        let standalone_poison = format!(
            "{base}\n[[packages]]\nname = \"alpha\"\nversion = \"1.0.0\"\nintegrity = \"sha512-{}\"\n",
            "B".repeat(86)
        );
        assert!(
            repair_clean_merged_lockfile(&standalone_poison)
                .unwrap()
                .is_none()
        );

        let root_aliases_poison = format!("{base}\n[root-aliases]\nfoo = \"alpha\"\n");
        assert!(
            repair_clean_merged_lockfile(&root_aliases_poison)
                .unwrap()
                .is_none()
        );

        // Single-side conflict fallback must also reject stray standalone sections.
        let single_side_poison = format!(
            "{base}\n<<<<<<< HEAD\n[root-aliases]\nfoo = \"alpha\"\n=======\n[importers.\"packages/b\"\n>>>>>>> feature\n"
        );
        let err = repair_conflicted_lockfile(&single_side_poison)
            .expect_err("single-side workspace repair must reject [root-aliases]");
        assert!(err.to_string().contains("[root-aliases]"), "err: {err}");
    }

    #[test]
    fn duplicate_locked_package_references_are_rejected_before_remap_cloning() {
        let mut v17_union = Lockfile::new();
        v17_union
            .absorb_importer("packages/a", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        let v17_alpha_id = v17_union.workspace_packages.keys().next().unwrap().clone();
        let dup_base_toml = v17_union.to_toml().unwrap();
        let dup_toml = dup_base_toml.replacen(
            &format!("locked-packages = [\n    \"{v17_alpha_id}\","),
            &format!("locked-packages = [\n    \"{v17_alpha_id}\",\n    \"{v17_alpha_id}\","),
            1,
        );
        assert!(repair_clean_merged_lockfile(&dup_toml).unwrap().is_none());

        // Direct remap_snapshot_ids check with many repeated short legacy IDs.
        let mut snap = v17_union.importers["packages/a"].clone();
        snap.locked_packages = vec!["sha256:short".to_string(); 500];
        let mut remap = std::collections::HashMap::new();
        remap.insert("sha256:short".to_string(), v17_alpha_id);
        assert!(remap_snapshot_ids(&snap, &remap, &v17_union.workspace_packages).is_none());
    }

    #[test]
    fn hunk_mangled_package_row_and_array_subtable_omit_only_affected_importer_while_clean_tampering_stays_fatal()
     {
        let mut two_importers = Lockfile::new();
        let mut a = standalone_with(&[("alpha", "1.0.0", 'A')]);
        a.packages[0]
            .registry_signatures
            .push(crate::model::LockedRegistrySignature {
                keyid: Some("SHA256:test-key".to_string()),
                sig: Some("sig-original".to_string()),
            });
        two_importers.absorb_importer("packages/a", a).unwrap();
        two_importers
            .absorb_importer("packages/b", standalone_with(&[("bravo", "1.0.0", 'B')]))
            .unwrap();
        let two_toml = two_importers.to_toml().unwrap();
        let alpha_key = two_importers
            .workspace_packages
            .keys()
            .find(|k| k.starts_with("alpha@"))
            .unwrap()
            .clone();
        let bravo_key = two_importers
            .workspace_packages
            .keys()
            .find(|k| k.starts_with("bravo@"))
            .unwrap()
            .clone();

        // 1. Hunk inside `[[workspace-packages."alpha".registry-signatures]]` drops only packages/a.
        let sig_conflicted = two_toml.replacen(
            "sig = \"sig-original\"",
            "<<<<<<< HEAD\nsig = \"sig-ours\"\n=======\nsig = \"sig-theirs\"\n>>>>>>> feature",
            1,
        );
        assert!(has_git_conflict_markers(&sig_conflicted));
        let repaired = repair_conflicted_lockfile(&sig_conflicted)
            .expect("hunk inside [[workspace-packages...registry-signatures]] must drop only affected importer");
        assert_eq!(repaired.omitted_importers, vec!["packages/a".to_string()]);
        assert!(
            repaired
                .merged_lockfile
                .as_lockfile()
                .importers
                .contains_key("packages/b")
        );

        // 2. Clean-text tampering in `alpha` followed by an unrelated differing conflict
        // starting at `[workspace-packages."bravo"]` must remain fatal.
        let alpha_header = format!("[workspace-packages.\"{alpha_key}\"]");
        let bravo_header = format!("[workspace-packages.\"{bravo_key}\"]");
        let alpha_pos = two_toml.find(&alpha_header).unwrap();
        let (before_alpha, from_alpha) = two_toml.split_at(alpha_pos);
        let tampered_then_bravo_conflict = format!(
            "{before_alpha}{}",
            from_alpha
                .replacen("version = \"1.0.0\"", "version = \"1.0.9\"", 1)
                .replacen(
                    &bravo_header,
                    &format!(
                        "<<<<<<< HEAD\n{bravo_header}\n=======\n{bravo_header} # branch\n>>>>>>> feature"
                    ),
                    1,
                )
        );
        let err = repair_conflicted_lockfile(&tampered_then_bravo_conflict)
            .expect_err("clean-text tampering before unrelated conflict must stay fatal");
        assert!(is_fatal_conflict_repair_error(&err), "err: {err}");
    }

    #[test]
    fn single_side_fallback_records_importers_unique_to_unparseable_side_as_omitted() {
        let mut union = Lockfile::new();
        union
            .absorb_importer("packages/a", standalone_with(&[("alpha", "1.0.0", 'A')]))
            .unwrap();
        let base = union.to_toml().unwrap();
        let conflicted = format!(
            "{base}\n<<<<<<< HEAD\n=======\n[importers.\"packages/new-member\"]\nlocked-packages = [broken\n>>>>>>> feature\n"
        );
        let repaired = repair_conflicted_lockfile(&conflicted)
            .expect("single-side fallback should succeed from valid ours side");
        assert_eq!(repaired.parsed_sides, 1);
        assert!(repaired.dropped_side_note.is_some());
        assert_eq!(
            repaired.omitted_importers,
            vec!["packages/new-member".to_string()]
        );
    }

    #[test]
    fn clean_repair_refuses_inputs_exceeding_lockfile_size_cap() {
        let oversized = " ".repeat(crate::TOML_LOCKFILE_SIZE_CAP_BYTES as usize + 1);
        assert!(repair_clean_merged_lockfile(&oversized).unwrap().is_none());
    }

    #[test]
    fn standalone_conflict_repair_preserves_non_conflicting_pins_from_both_sides() {
        let ours = standalone_with(&[("ms", "2.1.3", 'A'), ("is-number", "7.0.0", 'B')]);
        let theirs = standalone_with(&[("ms", "2.1.3", 'A'), ("debug", "4.3.4", 'C')]);
        let conflicted = format!(
            "<<<<<<< HEAD\n{}=======\n{}>>>>>>> origin/main\n",
            ours.to_toml().unwrap(),
            theirs.to_toml().unwrap()
        );
        let repaired = repair_conflicted_lockfile(&conflicted)
            .expect("standalone conflict repair must succeed");
        let lf = repaired.merged_lockfile.as_lockfile();
        assert!(
            lf.packages
                .iter()
                .any(|p| p.name == "is-number" && p.version == "7.0.0"),
            "ours pin is-number@7.0.0 must be preserved"
        );
        assert!(
            lf.packages
                .iter()
                .any(|p| p.name == "debug" && p.version == "4.3.4"),
            "theirs pin debug@4.3.4 must be preserved instead of dropped"
        );
        assert_eq!(
            lf.root_resolutions.get("debug").map(|r| r.version.as_str()),
            Some("4.3.4")
        );
    }

    #[test]
    fn workspace_conflict_repair_preserves_theirs_pins_in_same_importer_and_tracks_conflicted() {
        let mut ours = Lockfile::new();
        ours.absorb_importer(
            "packages/a",
            standalone_with(&[("ms", "2.1.3", 'A'), ("is-number", "7.0.0", 'B')]),
        )
        .unwrap();
        let mut theirs = Lockfile::new();
        theirs
            .absorb_importer(
                "packages/a",
                standalone_with(&[("ms", "2.1.3", 'A'), ("debug", "4.3.4", 'C')]),
            )
            .unwrap();
        let conflicted = format!(
            "<<<<<<< HEAD\n{}=======\n{}>>>>>>> origin/main\n",
            ours.to_toml().unwrap(),
            theirs.to_toml().unwrap()
        );
        let repaired = repair_conflicted_lockfile(&conflicted)
            .expect("workspace conflict repair must succeed");
        let projected = repaired
            .merged_lockfile
            .project_importer("packages/a")
            .unwrap();
        assert!(
            projected
                .packages
                .iter()
                .any(|p| p.name == "is-number" && p.version == "7.0.0"),
            "ours pin is-number@7.0.0 must be preserved"
        );
        assert!(
            projected
                .packages
                .iter()
                .any(|p| p.name == "debug" && p.version == "4.3.4"),
            "theirs pin debug@4.3.4 must be preserved"
        );
    }
}
