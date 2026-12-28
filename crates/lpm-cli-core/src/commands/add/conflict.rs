use crate::prompt::prompt_err;
use lpm_common::LpmError;
use lpm_common::color::Painted;
use std::io::Read;
use std::path::Path;

/// Result of handling a file conflict.
pub(super) enum ConflictAction {
    /// The destination already holds the incoming content.
    Unchanged,
    Skip,
    Overwrite,
}

/// Files longer than this are compared but not shown.
const MAX_DIFF_BYTES: u64 = 1024 * 1024;

/// Lines around each change that the diff shows.
const DIFF_CONTEXT_LINES: usize = 3;

/// The existing and the incoming text of a conflict, or `None` when either
/// isn't text short enough to show.
fn conflict_texts(
    source_path: &Path,
    target_path: &Path,
    new_content: Option<&str>,
) -> Result<Option<(String, String)>, LpmError> {
    let read = |path: &Path| match lpm_common::read_text_file_capped(path, MAX_DIFF_BYTES) {
        Ok(text) => Ok(Some(text)),
        Err(
            lpm_common::BoundedReadError::TooLarge { .. }
            | lpm_common::BoundedReadError::InvalidUtf8 { .. },
        ) => Ok(None),
        Err(error) => Err(LpmError::from(error)),
    };
    let incoming = match new_content {
        Some(text) if text.len() as u64 > MAX_DIFF_BYTES => None,
        Some(text) => Some(text.to_owned()),
        None => read(source_path)?,
    };
    Ok(match incoming {
        Some(incoming) => read(target_path)?.map(|existing| (existing, incoming)),
        None => None,
    })
}

/// How many lines a patch adds and removes.
fn changed_lines(patch: &diffy::Patch<'_, str>) -> (usize, usize) {
    let mut added = 0;
    let mut removed = 0;
    for line in patch.hunks().iter().flat_map(diffy::Hunk::lines) {
        match line {
            diffy::Line::Insert(_) => added += 1,
            diffy::Line::Delete(_) => removed += 1,
            diffy::Line::Context(_) => {}
        }
    }
    (added, removed)
}

/// A patch as the terminal shows it: line numbers of the file each line is
/// in, with removed lines above the ones that replace them.
fn format_conflict_diff(patch: &diffy::Patch<'_, str>) -> String {
    use std::fmt::Write as _;

    let mut shown = String::new();
    for (index, hunk) in patch.hunks().iter().enumerate() {
        if index > 0 {
            let _ = writeln!(shown, "{}", "     ⋮".dimmed());
        }
        let mut old_line = hunk.old_range().start();
        let mut new_line = hunk.new_range().start();
        for line in hunk.lines() {
            let _ = match line {
                diffy::Line::Context(text) => {
                    let row = writeln!(
                        shown,
                        "  {new_line:>4}   {}",
                        lpm_common::sanitize_terminal_inline(text.trim_end_matches(['\r', '\n']))
                    );
                    old_line += 1;
                    new_line += 1;
                    row
                }
                diffy::Line::Delete(text) => {
                    let row = writeln!(
                        shown,
                        "  {old_line:>4} {} {}",
                        "-".red(),
                        lpm_common::sanitize_terminal_inline(text.trim_end_matches(['\r', '\n']))
                            .red()
                    );
                    old_line += 1;
                    row
                }
                diffy::Line::Insert(text) => {
                    let row = writeln!(
                        shown,
                        "  {new_line:>4} {} {}",
                        "+".green(),
                        lpm_common::sanitize_terminal_inline(text.trim_end_matches(['\r', '\n']))
                            .green()
                    );
                    new_line += 1;
                    row
                }
            };
        }
    }
    shown
}

const COMPARE_CHUNK_BYTES: usize = 64 * 1024;

/// Whether the destination already holds exactly what `lpm add` would write:
/// the rewritten text of a JavaScript or TypeScript file, or the bytes of
/// any other source file.
fn destination_matches_incoming(
    source_path: &Path,
    target_path: &Path,
    new_content: Option<&str>,
) -> Result<bool, LpmError> {
    let target_len = target_path.metadata()?.len();
    match new_content {
        Some(text) => {
            if target_len != text.len() as u64 {
                return Ok(false);
            }
            Ok(same_contents(
                std::fs::File::open(target_path)?,
                text.as_bytes(),
            )?)
        }
        None => {
            if target_len != source_path.metadata()?.len() {
                return Ok(false);
            }
            Ok(same_contents(
                std::fs::File::open(target_path)?,
                std::fs::File::open(source_path)?,
            )?)
        }
    }
}

fn same_contents(mut left: impl Read, mut right: impl Read) -> std::io::Result<bool> {
    let mut left_chunk = vec![0_u8; COMPARE_CHUNK_BYTES];
    let mut right_chunk = vec![0_u8; COMPARE_CHUNK_BYTES];
    loop {
        let left_read = read_chunk(&mut left, &mut left_chunk)?;
        let right_read = read_chunk(&mut right, &mut right_chunk)?;
        if left_chunk[..left_read] != right_chunk[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

/// Fills `chunk` unless the reader ends first, so two readers of the same
/// bytes yield chunks of the same length.
fn read_chunk(reader: &mut impl Read, chunk: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < chunk.len() {
        match reader.read(&mut chunk[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Handle a file conflict when the destination already exists.
///
/// Compares content and prompts the user with diff preview when interactive.
pub(super) fn handle_file_conflict(
    source_path: &Path,
    target_path: &Path,
    new_content: Option<&str>,
    force: bool,
    yes: bool,
    json_output: bool,
) -> Result<ConflictAction, LpmError> {
    if force {
        return Ok(ConflictAction::Overwrite);
    }

    if destination_matches_incoming(source_path, target_path, new_content)? {
        return Ok(ConflictAction::Unchanged);
    }

    if yes
        || json_output
        || !std::io::IsTerminal::is_terminal(&std::io::stdin())
        || !std::io::IsTerminal::is_terminal(&std::io::stderr())
    {
        return Ok(ConflictAction::Skip);
    }

    let texts = conflict_texts(source_path, target_path, new_content)?;
    let patch = texts.as_ref().map(|(existing, incoming)| {
        diffy::DiffOptions::new()
            .set_context_len(DIFF_CONTEXT_LINES)
            .create_patch(existing, incoming)
    });

    // Show diff preview
    let rel_display = target_path.file_name().map_or_else(
        || target_path.display().to_string(),
        |n| n.to_string_lossy().to_string(),
    );

    eprintln!("{}", format_file_conflict_header(&rel_display));

    let mut choice = cliclack::select("How to handle?")
        .item("skip", "Skip (keep existing)", "")
        .item("overwrite", "Overwrite", "");
    if let Some(patch) = &patch {
        let (added, removed) = changed_lines(patch);
        eprintln!(
            "    {} lines added, {} lines removed",
            format!("+{added}").green(),
            format!("-{removed}").red()
        );
        choice = choice.item("diff", "View full diff", "");
    }
    let action: &str = choice
        .initial_value("skip")
        .interact()
        .map_err(prompt_err)?;

    match action {
        "skip" => Ok(ConflictAction::Skip),
        "overwrite" => Ok(ConflictAction::Overwrite),
        "diff" => {
            if let Some(patch) = &patch {
                eprintln!("\n  --- existing");
                eprintln!("  +++ incoming\n");
                eprintln!("{}", format_conflict_diff(patch));
            }

            // Re-prompt after showing diff
            let re_action: &str = cliclack::select("How to handle?")
                .item("skip", "Skip (keep existing)", "")
                .item("overwrite", "Overwrite", "")
                .initial_value("skip")
                .interact()
                .map_err(prompt_err)?;

            match re_action {
                "overwrite" => Ok(ConflictAction::Overwrite),
                _ => Ok(ConflictAction::Skip),
            }
        }
        _ => Ok(ConflictAction::Skip),
    }
}

fn format_file_conflict_header(rel_display: &str) -> String {
    format!(
        "\n  {} File exists: {}",
        "!".yellow(),
        lpm_common::sanitize_terminal_inline(rel_display)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn files(source: &[u8], target: &[u8]) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("incoming.css");
        let target_path = directory.path().join("existing.css");
        std::fs::write(&source_path, source).unwrap();
        std::fs::write(&target_path, target).unwrap();
        (directory, source_path, target_path)
    }

    #[test]
    fn an_identical_file_that_is_not_rewritten_matches() {
        let contents = b".card { color: red }\n".repeat(10_000);
        let (_directory, source, target) = files(&contents, &contents);

        assert!(destination_matches_incoming(&source, &target, None).unwrap());
    }

    #[test]
    fn a_rewritten_file_past_the_size_limit_has_no_diff() {
        let (_directory, source, target) = files(b"short", b"short");
        let rewritten = "x".repeat(MAX_DIFF_BYTES as usize + 1);

        assert!(
            conflict_texts(&source, &target, Some(&rewritten))
                .unwrap()
                .is_none()
        );
        assert!(
            conflict_texts(&source, &target, Some("shorter"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_file_that_is_not_rewritten_and_differs_does_not_match() {
        let (_directory, source, target) = files(b".card { color: red }", b".card { color: tan }");
        assert!(!destination_matches_incoming(&source, &target, None).unwrap());

        let (_directory, source, target) = files(b".card {}", b".card {}\n.extra {}");
        assert!(!destination_matches_incoming(&source, &target, None).unwrap());
    }

    #[test]
    fn rewritten_text_is_compared_instead_of_the_source_file() {
        let (_directory, source, target) = files(b"import x from '~/x'", b"import x from '@/x'");

        assert!(
            destination_matches_incoming(&source, &target, Some("import x from '@/x'")).unwrap()
        );
        assert!(
            !destination_matches_incoming(&source, &target, Some("import x from '#/x'")).unwrap()
        );
    }

    fn shown_diff(existing: &str, incoming: &str) -> (String, (usize, usize)) {
        lpm_common::color::set_enabled(false);
        let patch = diffy::DiffOptions::new()
            .set_context_len(DIFF_CONTEXT_LINES)
            .create_patch(existing, incoming);
        (format_conflict_diff(&patch), changed_lines(&patch))
    }

    fn numbered(count: usize) -> String {
        (1..=count).map(|line| format!("line {line}\n")).collect()
    }

    #[test]
    fn a_line_inserted_at_the_top_is_the_only_change_shown() {
        let existing = numbered(20);

        let (shown, counts) = shown_diff(&existing, &format!("inserted\n{existing}"));

        assert_eq!(counts, (1, 0));
        assert_eq!(
            shown,
            "     1 + inserted\n     2   line 1\n     3   line 2\n     4   line 3\n"
        );
    }

    #[test]
    fn a_diff_shows_the_end_of_the_longer_file() {
        for (existing, incoming, tail, counts) in [
            (numbered(3), numbered(5), "+ line 5", (2, 0)),
            (numbered(5), numbered(3), "- line 5", (0, 2)),
        ] {
            let (shown, changed) = shown_diff(&existing, &incoming);

            assert!(shown.trim_end().ends_with(tail), "{shown}");
            assert_eq!(changed, counts);
        }
    }

    #[test]
    fn a_diff_marks_the_lines_it_leaves_out_between_changes() {
        let existing = numbered(30);
        let incoming = existing
            .replace("line 2\n", "second\n")
            .replace("line 28\n", "late\n");

        let (shown, counts) = shown_diff(&existing, &incoming);

        assert_eq!(counts, (2, 2));
        assert_eq!(shown.matches('⋮').count(), 1, "{shown}");
        assert!(shown.contains("    28 - line 28\n    28 + late"), "{shown}");
        assert!(!shown.contains("line 15"), "{shown}");
    }

    #[test]
    fn a_file_that_is_not_rewritten_can_be_shown_when_it_is_text() {
        let (_directory, source, target) = files(b".new {}\n", b".old {}\n");
        assert_eq!(
            conflict_texts(&source, &target, None).unwrap(),
            Some((".old {}\n".into(), ".new {}\n".into()))
        );
        assert_eq!(
            conflict_texts(&source, &target, Some("rewritten")).unwrap(),
            Some((".old {}\n".into(), "rewritten".into()))
        );

        let (_directory, source, target) = files(b"\xff\x00", b"text");
        assert_eq!(conflict_texts(&source, &target, None).unwrap(), None);
    }

    #[test]
    fn file_conflict_header_uses_slim_warning_glyph() {
        lpm_common::color::set_enabled(false);

        assert_eq!(
            format_file_conflict_header("button.tsx"),
            "\n  ! File exists: button.tsx"
        );
    }
}
