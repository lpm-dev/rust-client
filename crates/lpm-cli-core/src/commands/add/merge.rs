//! Three-way merge and base-content cache for `lpm add --update`.
//!
//! Stores clean upstream delivered text bytes under `.lpm/added-source-bases/<hex>.base`
//! (keyed by SHA-256 digest) so `lpm add --update` can perform local 3-way merges
//! with `diffy` even for shadcn items or unpublished versions, verifying every
//! cached base against `installed_digest` before merging.

use crate::added_sources_state::AddedSourcesState;
use lpm_common::LpmError;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const BASE_CACHE_DIR: &str = "added-source-bases";
pub const MAX_CACHED_BASE_BYTES: usize = 1024 * 1024;
const MAX_CONFLICT_MARKER_LEN: usize = 64;
const MAX_MERGE_LINES: usize = 8_000;

/// Conflict resolution strategy for `lpm add --update`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MergeStrategy {
    /// Emit standard Git-style conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`)
    /// when local edits overlap upstream changes.
    #[default]
    Markers,
    /// Prefer local edits (`--ours`) on overlapping conflicts while preserving
    /// non-overlapping upstream hunks.
    Ours,
    /// Prefer upstream changes (`--theirs`) on overlapping conflicts while
    /// preserving non-overlapping local hunks.
    Theirs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreeWayMergeResult {
    /// Upstream did not change relative to `base`, or `ours` already equals `theirs`.
    NoChange,
    /// Merged cleanly with no overlapping hunks.
    Clean(Vec<u8>),
    /// Overlapping changes produced conflict markers (caller writes and flags conflict).
    Conflicted(Vec<u8>),
    /// Resolved by `--ours` strategy (keeps local hunks on conflict).
    ResolvedOurs(Vec<u8>),
    /// Resolved by `--theirs` strategy (takes upstream hunks on conflict).
    ResolvedTheirs(Vec<u8>),
    /// Local file already contains unresolved conflict markers; caller must refuse
    /// to nest markers until the user resolves them or passes `--force`.
    AlreadyConflicted,
    /// Non-UTF-8 binary file; caller should fall back to standard conflict handling.
    BinaryFallback,
}

/// Returns true if `bytes` appear to contain unresolved Git/diff3 conflict markers.
pub fn contains_conflict_markers(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut saw_start = false;
    let mut saw_mid = false;
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with("<<<<<<<")
            && (line.len() == 7 || line.as_bytes()[7] == b' ' || line.as_bytes()[7] == b'<')
        {
            saw_start = true;
        } else if saw_start && line.len() >= 7 && line.bytes().all(|b| b == b'=') {
            saw_mid = true;
        } else if saw_mid
            && line.starts_with(">>>>>>>")
            && (line.len() == 7 || line.as_bytes()[7] == b' ' || line.as_bytes()[7] == b'>')
        {
            return true;
        }
    }
    false
}

/// Runs a 3-way merge of `base` -> (`ours`, `theirs`) using `diffy`.
///
/// Normalizes CRLF -> LF during diffing (restoring CRLF if `ours` used CRLF)
/// and ensures inputs end with a newline before merging so `diffy` never glues
/// conflict markers onto an unterminated last line.
pub fn three_way_merge(
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    strategy: MergeStrategy,
) -> ThreeWayMergeResult {
    let (Ok(base_raw), Ok(ours_raw), Ok(theirs_raw)) = (
        std::str::from_utf8(base),
        std::str::from_utf8(ours),
        std::str::from_utf8(theirs),
    ) else {
        if base == theirs || ours == theirs {
            return ThreeWayMergeResult::NoChange;
        }
        return match strategy {
            MergeStrategy::Ours => ThreeWayMergeResult::ResolvedOurs(ours.to_vec()),
            MergeStrategy::Theirs => ThreeWayMergeResult::ResolvedTheirs(theirs.to_vec()),
            MergeStrategy::Markers => ThreeWayMergeResult::BinaryFallback,
        };
    };

    if contains_conflict_markers(ours) {
        return ThreeWayMergeResult::AlreadyConflicted;
    }

    if base == theirs || ours == theirs {
        return ThreeWayMergeResult::NoChange;
    }

    if base.len() > MAX_CACHED_BASE_BYTES
        || ours.len() > MAX_CACHED_BASE_BYTES
        || theirs.len() > MAX_CACHED_BASE_BYTES
    {
        return match strategy {
            MergeStrategy::Ours => ThreeWayMergeResult::NoChange,
            MergeStrategy::Theirs => ThreeWayMergeResult::ResolvedTheirs(theirs.to_vec()),
            MergeStrategy::Markers => ThreeWayMergeResult::BinaryFallback,
        };
    }

    let ours_had_crlf = ours_raw.contains("\r\n");
    let ours_had_trailing_lf = ours_raw.ends_with('\n');
    let base_lf = base_raw.replace("\r\n", "\n");
    let ours_lf = ours_raw.replace("\r\n", "\n");
    let theirs_lf = theirs_raw.replace("\r\n", "\n");

    if base_lf == theirs_lf || ours_lf == theirs_lf {
        return ThreeWayMergeResult::NoChange;
    }

    if base_lf.lines().count() + theirs_lf.lines().count() > MAX_MERGE_LINES {
        return match strategy {
            MergeStrategy::Ours => ThreeWayMergeResult::NoChange,
            MergeStrategy::Theirs => ThreeWayMergeResult::ResolvedTheirs(theirs.to_vec()),
            MergeStrategy::Markers => ThreeWayMergeResult::BinaryFallback,
        };
    }

    // Ensure every non-empty input ends with `\n` so diffy always places
    // conflict markers on their own lines rather than gluing them to content.
    let ensure_lf = |s: &str| -> String {
        if s.is_empty() || s.ends_with('\n') {
            s.to_string()
        } else {
            format!("{s}\n")
        }
    };
    let base_norm = ensure_lf(&base_lf);
    let ours_norm = ensure_lf(&ours_lf);
    let theirs_norm = ensure_lf(&theirs_lf);

    let restore_format = |mut text: String| -> Vec<u8> {
        if !ours_had_trailing_lf && !theirs_lf.ends_with('\n') && text.ends_with('\n') {
            text.pop();
        }
        if ours_had_crlf {
            text = text.replace('\n', "\r\n");
        }
        text.into_bytes()
    };

    let marker_len_opt = safe_conflict_marker_len(&base_norm, &ours_norm, &theirs_norm);
    let mut opts = diffy::MergeOptions::new();
    if let Some(marker_len) = marker_len_opt {
        opts.set_conflict_marker_length(marker_len);
    }

    match opts.merge(&base_norm, &ours_norm, &theirs_norm) {
        Ok(merged) => {
            let bytes = restore_format(merged);
            if bytes == ours {
                ThreeWayMergeResult::NoChange
            } else {
                ThreeWayMergeResult::Clean(bytes)
            }
        }
        Err(conflicted) => {
            let Some(marker_len) = marker_len_opt else {
                return match strategy {
                    MergeStrategy::Ours => ThreeWayMergeResult::NoChange,
                    MergeStrategy::Theirs => ThreeWayMergeResult::ResolvedTheirs(theirs.to_vec()),
                    MergeStrategy::Markers => ThreeWayMergeResult::BinaryFallback,
                };
            };
            match strategy {
                MergeStrategy::Markers => {
                    ThreeWayMergeResult::Conflicted(restore_format(conflicted))
                }
                MergeStrategy::Ours => {
                    let resolved =
                        resolve_diff3_conflicts(&conflicted, marker_len, true).unwrap_or(ours_norm);
                    let bytes = restore_format(resolved);
                    if bytes == ours {
                        ThreeWayMergeResult::NoChange
                    } else {
                        ThreeWayMergeResult::ResolvedOurs(bytes)
                    }
                }
                MergeStrategy::Theirs => {
                    let resolved = resolve_diff3_conflicts(&conflicted, marker_len, false)
                        .unwrap_or(theirs_norm);
                    ThreeWayMergeResult::ResolvedTheirs(restore_format(resolved))
                }
            }
        }
    }
}

/// Computes a conflict marker width strictly larger than any run of `<`, `|`,
/// `=`, or `>` in all three inputs so `resolve_diff3_conflicts` can never
/// confuse user content with a diff3 marker line.
fn safe_conflict_marker_len(base: &str, ours: &str, theirs: &str) -> Option<usize> {
    let mut max_run = 7usize;
    for text in [base, ours, theirs] {
        for line in text.lines() {
            let first = line.as_bytes().first().copied();
            if matches!(first, Some(b'<' | b'|' | b'=' | b'>')) {
                let ch = first.unwrap();
                let run = line.bytes().take_while(|&b| b == ch).count();
                if run >= max_run {
                    max_run = run + 1;
                    if max_run > MAX_CONFLICT_MARKER_LEN {
                        return None;
                    }
                }
            }
        }
    }
    Some(max_run)
}

/// Resolves every diff3 conflict hunk in `conflicted` by keeping either the
/// `ours` side (`keep_ours == true`) or the `theirs` side (`keep_ours == false`),
/// preserving all non-overlapping merged hunks outside conflict blocks.
fn resolve_diff3_conflicts(conflicted: &str, marker_len: usize, keep_ours: bool) -> Option<String> {
    let start_prefix = "<".repeat(marker_len);
    let orig_prefix = "|".repeat(marker_len);
    let mid_line = "=".repeat(marker_len);
    let end_prefix = ">".repeat(marker_len);

    enum State {
        Normal,
        Ours,
        Orig,
        Theirs,
    }

    let mut state = State::Normal;
    let mut out = String::with_capacity(conflicted.len());
    for chunk in conflicted.split_inclusive('\n') {
        let stripped = chunk.strip_suffix('\n').unwrap_or(chunk);
        let stripped = stripped.strip_suffix('\r').unwrap_or(stripped);
        match state {
            State::Normal => {
                if stripped.starts_with(&start_prefix) {
                    state = State::Ours;
                } else {
                    out.push_str(chunk);
                }
            }
            State::Ours => {
                if stripped.starts_with(&orig_prefix) {
                    state = State::Orig;
                } else if stripped == mid_line {
                    state = State::Theirs;
                } else if keep_ours {
                    out.push_str(chunk);
                }
            }
            State::Orig => {
                if stripped == mid_line {
                    state = State::Theirs;
                }
            }
            State::Theirs => {
                if stripped.starts_with(&end_prefix) {
                    state = State::Normal;
                } else if !keep_ours {
                    out.push_str(chunk);
                }
            }
        }
    }
    matches!(state, State::Normal).then_some(out)
}

fn digest_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn strip_sha256_prefix(digest: &str) -> Option<&str> {
    let hex = digest.strip_prefix("sha256-").unwrap_or(digest);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex)
    } else {
        None
    }
}

fn is_safe_base_cache_dir(project_dir: &Path) -> Option<PathBuf> {
    let lpm_dir = project_dir.join(".lpm");
    if let Ok(meta) = std::fs::symlink_metadata(&lpm_dir)
        && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir())
    {
        return None;
    }
    let bases_dir = lpm_dir.join(BASE_CACHE_DIR);
    if let Ok(meta) = std::fs::symlink_metadata(&bases_dir)
        && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir())
    {
        return None;
    }
    Some(bases_dir)
}

fn is_text_mergeable(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_CACHED_BASE_BYTES
        && !bytes.contains(&0)
        && std::str::from_utf8(bytes).is_ok()
}

/// Reads a bounded text file up to `MAX_CACHED_BASE_BYTES`, returning `None`
/// for oversized or binary files so large assets are never loaded into RAM.
pub fn read_bounded_text_file(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if lpm_common::is_symlink_or_junction(&meta)
        || !meta.is_file()
        || meta.len() > MAX_CACHED_BASE_BYTES as u64
    {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    is_text_mergeable(&bytes).then_some(bytes)
}

/// Persists delivered upstream UTF-8 text bytes under `.lpm/added-source-bases/`
/// keyed by their SHA-256 digest. Best-effort: skips binary or >1 MiB files,
/// refuses symlinks/junctions, and writes atomically with owner-only permissions.
pub fn write_cached_base(project_dir: &Path, bytes: &[u8]) -> Result<(), LpmError> {
    if !is_text_mergeable(bytes) {
        return Ok(());
    }
    let Some(bases_dir) = is_safe_base_cache_dir(project_dir) else {
        return Ok(());
    };
    let hex = digest_hex(bytes);
    let dest = bases_dir.join(format!("{hex}.base"));
    if let Ok(meta) = std::fs::symlink_metadata(&dest) {
        if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
            return Ok(());
        }
        if meta.len() == bytes.len() as u64
            && let Ok(existing) = std::fs::read(&dest)
            && digest_hex(&existing) == hex
        {
            return Ok(());
        }
    }
    let lpm_dir =
        lpm_common::project_state::ensure_project_state_dir(project_dir).map_err(LpmError::Io)?;
    let bases_dir = lpm_dir.join(BASE_CACHE_DIR);
    if let Ok(meta) = std::fs::symlink_metadata(&bases_dir)
        && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir())
    {
        return Ok(());
    }
    std::fs::create_dir_all(&bases_dir).map_err(LpmError::Io)?;
    let dest = bases_dir.join(format!("{hex}.base"));
    lpm_common::atomic_write::write_file_atomic_with_options(
        &dest,
        bytes,
        lpm_common::atomic_write::AtomicWriteOptions::new().owner_only(),
    )
    .map_err(LpmError::Io)?;
    Ok(())
}

/// Persists a source file on disk into the base cache only when its metadata
/// size is within `MAX_CACHED_BASE_BYTES` and its content is valid UTF-8 text.
pub fn write_cached_base_from_file(project_dir: &Path, src_path: &Path) -> Result<(), LpmError> {
    let Some(bytes) = read_bounded_text_file(src_path) else {
        return Ok(());
    };
    write_cached_base(project_dir, &bytes)
}

/// Reads and verifies cached base bytes matching `expected_digest` (`sha256-<hex>`
/// or raw 64-char hex). Returns `None` if absent, symlinked/junctioned, oversized,
/// or corrupted.
pub fn read_cached_base(project_dir: &Path, expected_digest: &str) -> Option<Vec<u8>> {
    let bases_dir = is_safe_base_cache_dir(project_dir)?;
    let expected_hex = strip_sha256_prefix(expected_digest)?;
    let path = bases_dir.join(format!("{}.base", expected_hex.to_ascii_lowercase()));
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if lpm_common::is_symlink_or_junction(&meta)
        || !meta.is_file()
        || meta.len() > MAX_CACHED_BASE_BYTES as u64
    {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    if !digest_hex(&bytes).eq_ignore_ascii_case(expected_hex) {
        return None;
    }
    Some(bytes)
}

/// Loads committed `lpm-sources.json` from `project_dir` and removes any
/// `.lpm/added-source-bases/*.base` files no longer referenced. Call only
/// after the outermost source-delivery transaction has committed.
pub fn prune_unreferenced_bases_from_disk(project_dir: &Path) {
    let Ok(canonical) = project_dir.canonicalize() else {
        return;
    };
    if let Ok((state, _)) = crate::added_sources_state::load_state_with_snapshot(&canonical) {
        prune_unreferenced_bases(&canonical, &state);
    }
}

/// Removes `.lpm/added-source-bases/*.base` files that are no longer referenced
/// by any `installed_digest` in `state`. Best-effort; ignores I/O errors.
pub fn prune_unreferenced_bases(project_dir: &Path, state: &AddedSourcesState) {
    let Some(bases_dir) = is_safe_base_cache_dir(project_dir) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&bases_dir) else {
        return;
    };
    let live_hexes: HashSet<String> = state
        .packages
        .values()
        .flat_map(|rec| rec.files.values())
        .filter_map(|file| file.installed_digest.as_deref())
        .filter_map(strip_sha256_prefix)
        .map(str::to_ascii_lowercase)
        .collect();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
            continue;
        }
        let Some(stem) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".base"))
        else {
            continue;
        };
        if !live_hexes.contains(&stem.to_ascii_lowercase()) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn three_way_merge_merges_non_overlapping_edits_cleanly() {
        let base = b"line 1\nline 2\nline 3\nline 4\nline 5\n";
        let ours = b"line 1 (local)\nline 2\nline 3\nline 4\nline 5\n";
        let theirs = b"line 1\nline 2\nline 3\nline 4\nline 5 (upstream)\n";

        let merged = three_way_merge(base, ours, theirs, MergeStrategy::Markers);
        assert_eq!(
            merged,
            ThreeWayMergeResult::Clean(
                b"line 1 (local)\nline 2\nline 3\nline 4\nline 5 (upstream)\n".to_vec()
            )
        );
    }

    #[test]
    fn three_way_merge_handles_overlapping_conflicts_across_all_strategies() {
        let base = b"header\nctx1\nvalue = 1\nctx2\nfooter\n";
        let ours = b"header-local\nctx1\nvalue = 2\nctx2\nfooter\n";
        let theirs = b"header\nctx1\nvalue = 3\nctx2\nfooter-upstream\n";

        let ThreeWayMergeResult::Conflicted(marked) =
            three_way_merge(base, ours, theirs, MergeStrategy::Markers)
        else {
            panic!("expected conflict markers");
        };
        let marked_str = String::from_utf8(marked).unwrap();
        assert!(marked_str.contains("<<<<<<<"));
        assert!(marked_str.contains("value = 2"));
        assert!(marked_str.contains("value = 3"));
        assert!(marked_str.contains(">>>>>>>"));

        assert_eq!(
            three_way_merge(base, ours, theirs, MergeStrategy::Ours),
            ThreeWayMergeResult::ResolvedOurs(
                b"header-local\nctx1\nvalue = 2\nctx2\nfooter-upstream\n".to_vec()
            )
        );
        assert_eq!(
            three_way_merge(base, ours, theirs, MergeStrategy::Theirs),
            ThreeWayMergeResult::ResolvedTheirs(
                b"header-local\nctx1\nvalue = 3\nctx2\nfooter-upstream\n".to_vec()
            )
        );
    }

    #[test]
    fn three_way_merge_handles_missing_final_newline_and_crlf_line_endings() {
        // Missing final newline must not glue conflict markers onto content or drop hunks.
        let base = b"h1\nb\nc\nd\nf1";
        let ours = b"H\nb\nc\nd\nlocal";
        let theirs = b"h1\nb\nc2\nd\nf2";

        let ThreeWayMergeResult::ResolvedOurs(res_ours) =
            three_way_merge(base, ours, theirs, MergeStrategy::Ours)
        else {
            panic!("expected ResolvedOurs");
        };
        assert_eq!(res_ours, b"H\nb\nc2\nd\nlocal");

        let ThreeWayMergeResult::ResolvedTheirs(res_theirs) =
            three_way_merge(base, ours, theirs, MergeStrategy::Theirs)
        else {
            panic!("expected ResolvedTheirs");
        };
        assert_eq!(res_theirs, b"H\nb\nc2\nd\nf2");

        // CRLF checkout against LF base/theirs merges cleanly and preserves CRLF.
        let base_lf = b"a\nb\nc\n";
        let ours_crlf = b"A\r\nb\r\nc\r\n";
        let theirs_lf = b"a\nb\nC\n";
        assert_eq!(
            three_way_merge(base_lf, ours_crlf, theirs_lf, MergeStrategy::Markers),
            ThreeWayMergeResult::Clean(b"A\r\nb\r\nC\r\n".to_vec())
        );
    }

    #[test]
    fn three_way_merge_detects_no_change_and_existing_conflict_markers() {
        let base = b"a\nb\n";
        let ours = b"A\nb\n";
        assert_eq!(
            three_way_merge(base, ours, base, MergeStrategy::Markers),
            ThreeWayMergeResult::NoChange
        );

        let already_conflicted =
            b"<<<<<<< ours\nlocal\n||||||| original\nbase\n=======\ntheirs\n>>>>>>> theirs\n";
        assert_eq!(
            three_way_merge(base, already_conflicted, b"a\nB\n", MergeStrategy::Ours),
            ThreeWayMergeResult::AlreadyConflicted
        );
        // Existing conflict markers must still be flagged even when base == theirs.
        assert_eq!(
            three_way_merge(base, already_conflicted, base, MergeStrategy::Markers),
            ThreeWayMergeResult::AlreadyConflicted
        );
    }

    #[test]
    fn base_cache_round_trips_rejects_tampered_bytes_and_skips_binary() {
        let dir = TempDir::new().unwrap();
        let bytes = b"export const Button = () => null;\n";
        let digest = crate::added_sources_state::digest_bytes(bytes);

        write_cached_base(dir.path(), bytes).unwrap();
        assert_eq!(
            read_cached_base(dir.path(), &digest).as_deref(),
            Some(bytes.as_slice())
        );

        let hex = digest.strip_prefix("sha256-").unwrap();
        let cache_file = dir
            .path()
            .join(".lpm")
            .join(BASE_CACHE_DIR)
            .join(format!("{hex}.base"));
        std::fs::write(&cache_file, b"tampered").unwrap();
        assert!(read_cached_base(dir.path(), &digest).is_none());

        // Re-writing a valid base repairs a corrupted regular cache file.
        write_cached_base(dir.path(), bytes).unwrap();
        assert_eq!(
            read_cached_base(dir.path(), &digest).as_deref(),
            Some(bytes.as_slice())
        );

        // Binary content with NUL byte is skipped cleanly.
        let binary = b"\x89PNG\r\n\x1a\n\x00\x00";
        let bin_digest = crate::added_sources_state::digest_bytes(binary);
        write_cached_base(dir.path(), binary).unwrap();
        assert!(read_cached_base(dir.path(), &bin_digest).is_none());
    }
}
