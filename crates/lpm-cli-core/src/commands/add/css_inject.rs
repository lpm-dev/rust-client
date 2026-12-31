//! Reversible Tailwind v4 `css` / `cssVars` injection tracked in `lpm-sources.json`.
//!
//! Blocks are delimited by deterministic comment markers
//! (`/* lpm:start <marker> */` ... `/* lpm:end <marker> */`) and verified by
//! SHA-256 digest so `lpm add` updates unchanged blocks idempotently, preserves
//! user-edited blocks unless `--force` is set, and `lpm remove` excises
//! unchanged blocks cleanly without disturbing surrounding stylesheet rules.

use crate::added_sources_state::AddedSourceCssInjection;
use crate::commands::add::paths::validate_source_delivery_namespace;
use lpm_common::LpmError;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

const MARKER_START_PREFIX: &str = "/* lpm:start ";
const MARKER_END_PREFIX: &str = "/* lpm:end ";
const MARKER_SUFFIX: &str = " */";
const MAX_TARGET_CSS_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CssInjectionAction {
    Inserted,
    Updated,
    Unchanged,
}

#[derive(Debug, Clone)]
pub enum CssInjectionBytes {
    Applied {
        updated_bytes: Vec<u8>,
        record: AddedSourceCssInjection,
        action: CssInjectionAction,
    },
    PreserveEdited,
}

#[derive(Debug, Clone)]
pub enum CssRemovalBytes {
    Removed(Vec<u8>),
    PreserveEdited,
    AlreadyAbsent,
}

/// Sanitizes an item key into a safe marker identifier that cannot break out of
/// CSS block comments or span multiple lines.
pub fn sanitize_marker(raw: &str) -> Result<String, LpmError> {
    let cleaned: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    if cleaned.is_empty() || cleaned.contains("/*") || cleaned.contains("*/") {
        return Err(LpmError::SourcePackage(format!(
            "cannot construct a safe CSS injection marker for '{}'",
            lpm_common::sanitize_terminal_inline(raw)
        )));
    }
    Ok(cleaned)
}

/// Validates that a rendered CSS body cannot forge or break out of LPM's marker
/// comment delimiters.
fn validate_css_body(body: &str, marker: &str) -> Result<(), LpmError> {
    if body.contains('\0') {
        return Err(LpmError::SourcePackage(format!(
            "CSS payload for '{marker}' contains a NUL byte"
        )));
    }
    if body.contains(MARKER_START_PREFIX) || body.contains(MARKER_END_PREFIX) {
        return Err(LpmError::SourcePackage(format!(
            "CSS payload for '{marker}' contains a reserved LPM marker comment"
        )));
    }
    Ok(())
}

pub fn css_block_digest(body: &str) -> String {
    let normalized = body.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    let digest = Sha256::digest(trimmed.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256-{hex}")
}

/// Validates and resolves `components.json > tailwind.css` to a safe, existing
/// regular `.css` file strictly inside `project_dir`. Returns `Ok(None)` when
/// the file does not exist so callers can fall back to a manual snippet warning.
pub fn resolve_existing_css_target(
    project_dir: &Path,
    raw_css_path: &str,
) -> Result<Option<(PathBuf, PathBuf)>, LpmError> {
    let trimmed = raw_css_path.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(LpmError::SourcePackage(format!(
            "refusing CSS target '{}': path must be relative to the project root",
            lpm_common::sanitize_terminal_inline(trimmed)
        )));
    }
    let normalized_str = trimmed.replace('\\', "/");
    let mut rel = PathBuf::new();
    for component in Path::new(&normalized_str).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => rel.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LpmError::SourcePackage(format!(
                    "refusing CSS target '{}': path escapes project root",
                    lpm_common::sanitize_terminal_inline(trimmed)
                )));
            }
        }
    }
    if rel.as_os_str().is_empty() {
        return Ok(None);
    }
    let is_css = rel
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("css"));
    if !is_css {
        return Err(LpmError::SourcePackage(format!(
            "refusing CSS target '{}': target must be a .css file",
            lpm_common::sanitize_terminal_inline(trimmed)
        )));
    }

    let abs = project_dir.join(&rel);
    validate_source_delivery_namespace(project_dir, &abs)?;

    let mut cursor = project_dir.to_path_buf();
    for seg in rel.components() {
        cursor.push(seg);
        let meta = match std::fs::symlink_metadata(&cursor) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(LpmError::Io(err)),
        };
        if lpm_common::is_symlink_or_junction(&meta) {
            return Err(LpmError::SourcePackage(format!(
                "refusing CSS target '{}': path traverses a symlink or junction",
                rel.display()
            )));
        }
    }

    let meta = match std::fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(LpmError::Io(err)),
    };
    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
        return Err(LpmError::SourcePackage(format!(
            "refusing CSS target '{}': target must be a regular file, not a symlink or directory",
            rel.display()
        )));
    }
    if meta.len() > MAX_TARGET_CSS_BYTES {
        return Err(LpmError::SourcePackage(format!(
            "refusing CSS target '{}': file exceeds 4 MiB limit",
            rel.display()
        )));
    }
    let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;
    let canonical_target = abs.canonicalize().map_err(LpmError::Io)?;
    if !canonical_target.starts_with(&canonical_project) {
        return Err(LpmError::SourcePackage(format!(
            "refusing CSS target '{}': resolved path escapes project root",
            rel.display()
        )));
    }
    validate_source_delivery_namespace(&canonical_project, &canonical_target)?;
    Ok(Some((rel, canonical_target)))
}

/// Returns true if a project's `components.json > tailwind` configuration and
/// target stylesheet bytes look compatible with Tailwind v4 CSS injection.
/// Returns false for Tailwind v3 projects (non-empty `tailwind.config` or
/// legacy `@tailwind` directives without `@import "tailwindcss"`).
pub fn is_tailwind_v4_compatible(tailwind_config: Option<&str>, stylesheet_bytes: &[u8]) -> bool {
    if tailwind_config.is_some_and(|cfg| !cfg.trim().is_empty()) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(stylesheet_bytes) else {
        return false;
    };
    let has_v3_directive = text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("@tailwind ")
    });
    let has_v4_import = text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("@import ") && trimmed.contains("tailwindcss")
    });
    !has_v3_directive || has_v4_import
}

/// Custom CSS properties already declared in a project's stylesheet, grouped
/// by selector scope so injected `cssVars` never overwrite project-owned values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExistingCssVariables {
    pub theme: HashSet<String>,
    pub root: HashSet<String>,
    pub dark: HashSet<String>,
}

/// Recognizes a bare Tailwind v3 HSL triplet such as `"240 4.8% 95.9%"`,
/// `"0 72% 51%"`, or `"210 40% 98% / 0.5"` and wraps it in `hsl(...)` for
/// Tailwind v4. Leaves valid color functions (`oklch(...)`, `hsl(...)`, etc.),
/// hex colors, `var(...)`, and non-color values (`0.5rem`) untouched (`None`).
pub fn normalize_bare_hsl_triplet(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('(')
        || trimmed.contains(')')
        || trimmed.starts_with('#')
    {
        return None;
    }
    let (color_part, alpha_part) = match trimmed.split_once('/') {
        Some((c, a)) => (c.trim(), Some(a.trim())),
        None => (trimmed, None),
    };
    if let Some(alpha) = alpha_part {
        let num = alpha.strip_suffix('%').unwrap_or(alpha);
        if num.is_empty() || num.parse::<f64>().ok().is_none_or(|v| !v.is_finite()) {
            return None;
        }
    }
    let mut parts = color_part.split_whitespace();
    let h = parts.next()?;
    let s = parts.next()?;
    let l = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let h_num = h
        .strip_suffix("deg")
        .or_else(|| h.strip_suffix("grad"))
        .or_else(|| h.strip_suffix("rad"))
        .or_else(|| h.strip_suffix("turn"))
        .unwrap_or(h);
    if h_num.is_empty() || h_num.parse::<f64>().ok().is_none_or(|v| !v.is_finite()) {
        return None;
    }
    let s_num = s.strip_suffix('%')?;
    let l_num = l.strip_suffix('%')?;
    if s_num.is_empty()
        || l_num.is_empty()
        || s_num.parse::<f64>().ok().is_none_or(|v| !v.is_finite())
        || l_num.parse::<f64>().ok().is_none_or(|v| !v.is_finite())
    {
        return None;
    }
    Some(format!("hsl({trimmed})"))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CssBlockScope {
    /// Transparent wrapper such as `@layer base { ... }` whose direct children
    /// still act as top-level global rules.
    transparent_container: bool,
    theme: bool,
    root: bool,
    dark: bool,
}

fn classify_css_selector_scope(header: &str, in_global_context: bool) -> CssBlockScope {
    if !in_global_context {
        return CssBlockScope::default();
    }
    let trimmed = header.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "@layer" || lower.starts_with("@layer ") {
        return CssBlockScope {
            transparent_container: true,
            ..Default::default()
        };
    }
    if lower == "@theme" || lower.starts_with("@theme ") {
        return CssBlockScope {
            theme: true,
            ..Default::default()
        };
    }
    if lower.starts_with('@') {
        // Conditional at-rules (`@media`, `@supports`, `@container`, `@scope`,
        // `@keyframes`, etc.) are NOT global variable scopes.
        return CssBlockScope::default();
    }
    let mut scope = CssBlockScope::default();
    for part in trimmed.split(',') {
        let sel = part.trim();
        // Only exact global `:root` / `.dark` selectors qualify — reject
        // descendant/child/sibling combinators (e.g. `.dark .card`) and
        // narrowed compound selectors (e.g. `.dark.theme-blue`).
        if sel == ":root" {
            scope.root = true;
        } else if matches!(sel, ".dark" | "html.dark" | ":root.dark" | ".dark:root") {
            scope.dark = true;
        }
    }
    scope
}

fn strip_css_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                let next_ch = input[i + 1..].chars().next().unwrap();
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            if b == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // Preserve multi-byte UTF-8 sequences cleanly.
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parses CSS custom property declarations (`--foo: ...;`) in top-level (or
/// `@layer`-wrapped) `@theme`, `:root`, and `.dark` blocks.
///
/// Each entry in `exclude_markers` is `(marker, expected_digest)`. When
/// `expected_digest` is `Some(digest)`, that marker's block is excluded ONLY if
/// its body still matches `digest` (preserving user edits while allowing
/// byte-stable re-adds and keeping shared variables owned by each item). When
/// `expected_digest` is `None` (e.g. `--force` on the current item), the
/// marker's block is excluded unconditionally so `--force` can overwrite
/// user-edited blocks.
pub fn parse_existing_css_variables(
    stylesheet_text: &str,
    exclude_markers: &[(&str, Option<&str>)],
) -> ExistingCssVariables {
    let effective_text: std::borrow::Cow<'_, str> = if exclude_markers.is_empty() {
        std::borrow::Cow::Borrowed(stylesheet_text)
    } else {
        // Deduplicate markers while preserving ALL digests per marker
        // (with unconditional `None` taking precedence over digest sets),
        // then scan `line_offsets` in ONE O(N) pass across all excluded markers.
        enum MarkerExclusion<'a> {
            Unconditional,
            Digests(Vec<&'a str>),
        }
        let mut marker_order: Vec<(&str, MarkerExclusion<'_>)> =
            Vec::with_capacity(exclude_markers.len());
        let mut marker_to_idx: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::with_capacity(exclude_markers.len());
        for &(marker, expected_digest) in exclude_markers {
            if let Some(&idx) = marker_to_idx.get(marker) {
                match (&mut marker_order[idx].1, expected_digest) {
                    (slot, None) => *slot = MarkerExclusion::Unconditional,
                    (MarkerExclusion::Unconditional, Some(_)) => {}
                    (MarkerExclusion::Digests(digests), Some(digest)) => {
                        if !digests.contains(&digest) {
                            digests.push(digest);
                        }
                    }
                }
            } else {
                let idx = marker_order.len();
                marker_to_idx.insert(marker, idx);
                let excl = match expected_digest {
                    None => MarkerExclusion::Unconditional,
                    Some(digest) => MarkerExclusion::Digests(vec![digest]),
                };
                marker_order.push((marker, excl));
            }
        }

        let mut start_tags: std::collections::HashMap<String, usize> =
            std::collections::HashMap::with_capacity(marker_order.len());
        let mut end_tags: std::collections::HashMap<String, usize> =
            std::collections::HashMap::with_capacity(marker_order.len());
        for (idx, &(marker, _)) in marker_order.iter().enumerate() {
            start_tags.insert(format!("{MARKER_START_PREFIX}{marker}{MARKER_SUFFIX}"), idx);
            end_tags.insert(format!("{MARKER_END_PREFIX}{marker}{MARKER_SUFFIX}"), idx);
        }

        let line_offsets = compute_line_offsets(stylesheet_text);
        let mut spans: Vec<(Option<usize>, Option<usize>, bool)> =
            vec![(None, None, false); marker_order.len()];
        for (line_idx, &(_, _, line)) in line_offsets.iter().enumerate() {
            let trimmed = line.trim();
            if let Some(&m_idx) = start_tags.get(trimmed) {
                let entry = &mut spans[m_idx];
                if entry.0.is_some() {
                    entry.2 = true;
                } else {
                    entry.0 = Some(line_idx);
                }
            } else if let Some(&m_idx) = end_tags.get(trimmed) {
                let entry = &mut spans[m_idx];
                if entry.0.is_none() || entry.1.is_some() {
                    entry.2 = true;
                } else {
                    entry.1 = Some(line_idx);
                }
            }
        }

        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for (m_idx, &(start_line, end_line, invalid)) in spans.iter().enumerate() {
            if invalid {
                continue;
            }
            if let (Some(s), Some(e)) = (start_line, end_line) {
                let span = marker_span_from_indices(stylesheet_text, &line_offsets, s, e);
                let matches = match &marker_order[m_idx].1 {
                    MarkerExclusion::Unconditional => true,
                    MarkerExclusion::Digests(digests) => {
                        let actual = css_block_digest(&span.inner_body);
                        digests.iter().any(|&digest| digest == actual)
                    }
                };
                if matches {
                    ranges.push((span.block_start, span.block_end));
                }
            }
        }
        if ranges.is_empty() {
            std::borrow::Cow::Borrowed(stylesheet_text)
        } else {
            ranges.sort_unstable_by_key(|(start, _)| *start);
            let mut stripped = String::with_capacity(stylesheet_text.len());
            let mut cursor = 0usize;
            for (start, end) in ranges {
                if start >= cursor {
                    stripped.push_str(&stylesheet_text[cursor..start]);
                    cursor = end;
                } else if end > cursor {
                    cursor = end;
                }
            }
            stripped.push_str(&stylesheet_text[cursor..]);
            std::borrow::Cow::Owned(stripped)
        }
    };

    let cleaned = strip_css_comments(&effective_text);
    let mut vars = ExistingCssVariables::default();
    let mut scope_stack: Vec<CssBlockScope> = Vec::new();
    let mut buf = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    let record_decl = |decl: &str, stack: &[CssBlockScope], vars: &mut ExistingCssVariables| {
        let Some(scope) = stack.last().copied() else {
            return;
        };
        if !scope.theme && !scope.root && !scope.dark {
            return;
        }
        let Some((name, _val)) = decl.split_once(':') else {
            return;
        };
        let prop = name.trim();
        if !prop.starts_with("--") || prop.len() <= 2 {
            return;
        }
        if scope.theme {
            vars.theme.insert(prop.to_string());
        }
        if scope.root {
            vars.root.insert(prop.to_string());
        }
        if scope.dark {
            vars.dark.insert(prop.to_string());
        }
    };

    for ch in cleaned.chars() {
        if let Some(q) = quote {
            buf.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                buf.push(ch);
            }
            '{' => {
                let in_global_context = scope_stack.iter().all(|s| s.transparent_container);
                let scope = classify_css_selector_scope(&buf, in_global_context);
                scope_stack.push(scope);
                buf.clear();
            }
            ';' => {
                record_decl(&buf, &scope_stack, &mut vars);
                buf.clear();
            }
            '}' => {
                record_decl(&buf, &scope_stack, &mut vars);
                buf.clear();
                scope_stack.pop();
            }
            _ => buf.push(ch),
        }
    }

    vars
}

struct MarkerSpan {
    /// Byte offset where the marker block starts (including one preceding blank line if present).
    block_start: usize,
    /// Byte offset immediately after the end marker line.
    block_end: usize,
    /// Exact start of the `/* lpm:start ... */` line.
    marker_start: usize,
    /// Inner CSS body between the start and end marker lines.
    inner_body: String,
}

fn compute_line_offsets(content: &str) -> Vec<(usize, usize, &str)> {
    let mut line_offsets = Vec::new();
    let mut offset = 0usize;
    for chunk in content.split_inclusive('\n') {
        line_offsets.push((offset, offset + chunk.len(), chunk));
        offset += chunk.len();
    }
    if offset < content.len() {
        line_offsets.push((offset, content.len(), &content[offset..]));
    }
    line_offsets
}

fn marker_span_from_indices(
    content: &str,
    line_offsets: &[(usize, usize, &str)],
    s: usize,
    e: usize,
) -> MarkerSpan {
    let marker_start = line_offsets[s].0;
    let inner_start = line_offsets[s].1;
    let inner_end = line_offsets[e].0;
    let block_end = line_offsets[e].1;
    let end_has_trailing_nl = line_offsets[e].2.ends_with('\n');
    let mut block_start = marker_start;
    if end_has_trailing_nl {
        // Normal insertion after a newline-terminated file adds one separator
        // blank line (`eol`), so remove exactly that one blank line when present.
        if s > 0 && line_offsets[s - 1].2.trim().is_empty() {
            block_start = line_offsets[s - 1].0;
        }
    } else if s > 0 {
        // Insertion onto a file without a trailing newline emits `\n/* lpm:start ...`
        // with no trailing newline after `/* lpm:end ... */`; strip the single
        // newline we inserted at the end of line `s - 1`.
        let prev = line_offsets[s - 1].2;
        if prev.ends_with("\r\n") {
            block_start = marker_start.saturating_sub(2);
        } else if prev.ends_with('\n') {
            block_start = marker_start.saturating_sub(1);
        }
    }
    let inner_body = content[inner_start..inner_end].to_string();
    MarkerSpan {
        block_start,
        block_end,
        marker_start,
        inner_body,
    }
}

fn find_marker_span(content: &str, marker: &str) -> Result<Option<MarkerSpan>, LpmError> {
    let start_tag = format!("{MARKER_START_PREFIX}{marker}{MARKER_SUFFIX}");
    let end_tag = format!("{MARKER_END_PREFIX}{marker}{MARKER_SUFFIX}");

    let line_offsets = compute_line_offsets(content);

    let mut start_idx: Option<usize> = None;
    let mut end_idx: Option<usize> = None;
    for (idx, (_, _, line)) in line_offsets.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == start_tag {
            if start_idx.is_some() {
                return Err(LpmError::SourcePackage(format!(
                    "duplicate CSS start marker for '{marker}'"
                )));
            }
            start_idx = Some(idx);
        } else if trimmed == end_tag {
            if start_idx.is_none() || end_idx.is_some() {
                return Err(LpmError::SourcePackage(format!(
                    "unmatched CSS end marker for '{marker}'"
                )));
            }
            end_idx = Some(idx);
        }
    }

    match (start_idx, end_idx) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(LpmError::SourcePackage(format!(
            "unclosed CSS start marker for '{marker}'"
        ))),
        (Some(s), Some(e)) => Ok(Some(marker_span_from_indices(content, &line_offsets, s, e))),
        (None, Some(_)) => unreachable!("handled above"),
    }
}

/// Applies an idempotent, reversible CSS injection directly to in-memory
/// stylesheet bytes (supporting multiple items injecting into the same CSS file
/// within a single transaction).
pub fn apply_css_injection_to_bytes(
    original_bytes: &[u8],
    rel: &Path,
    raw_marker: &str,
    rendered_body: &str,
    previous: Option<&AddedSourceCssInjection>,
    force: bool,
) -> Result<CssInjectionBytes, LpmError> {
    let marker = sanitize_marker(raw_marker)?;
    validate_css_body(rendered_body, &marker)?;

    let original_text = std::str::from_utf8(original_bytes).map_err(|_| {
        LpmError::SourcePackage(format!(
            "cannot inject CSS into '{}': file is not valid UTF-8",
            rel.display()
        ))
    })?;

    let eol = if original_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let clean_body = rendered_body.replace("\r\n", "\n");
    let body_trimmed = clean_body.trim();
    let new_digest = css_block_digest(body_trimmed);
    let formatted_body = if eol == "\r\n" {
        body_trimmed.replace('\n', "\r\n")
    } else {
        body_trimmed.to_string()
    };
    let block = format!(
        "{MARKER_START_PREFIX}{marker}{MARKER_SUFFIX}{eol}{formatted_body}{eol}{MARKER_END_PREFIX}{marker}{MARKER_SUFFIX}{eol}"
    );
    let record = AddedSourceCssInjection {
        file: rel.to_path_buf(),
        marker: marker.clone(),
        digest: new_digest.clone(),
    };

    if let Some(span) = find_marker_span(original_text, &marker)? {
        let existing_digest = css_block_digest(&span.inner_body);
        if existing_digest == new_digest {
            return Ok(CssInjectionBytes::Applied {
                updated_bytes: original_bytes.to_vec(),
                record,
                action: CssInjectionAction::Unchanged,
            });
        }
        let matches_recorded = previous.is_some_and(|prev| prev.digest == existing_digest);
        if !matches_recorded && !force {
            return Ok(CssInjectionBytes::PreserveEdited);
        }
        let existing_had_trailing_nl =
            original_text[span.marker_start..span.block_end].ends_with('\n');
        let replacement = if existing_had_trailing_nl {
            block
        } else {
            block.trim_end_matches(['\r', '\n']).to_string()
        };
        let mut updated = String::with_capacity(original_text.len() + replacement.len());
        updated.push_str(&original_text[..span.marker_start]);
        updated.push_str(&replacement);
        updated.push_str(&original_text[span.block_end..]);
        if updated.len() > MAX_TARGET_CSS_BYTES as usize {
            return Err(LpmError::SourcePackage(format!(
                "refusing CSS injection into '{}': resulting file exceeds 4 MiB limit",
                rel.display()
            )));
        }
        return Ok(CssInjectionBytes::Applied {
            updated_bytes: updated.into_bytes(),
            record,
            action: CssInjectionAction::Updated,
        });
    }

    let mut updated = String::with_capacity(original_text.len() + block.len() + 4);
    updated.push_str(original_text);
    if updated.is_empty() {
        updated.push_str(&block);
    } else if updated.ends_with('\n') {
        updated.push_str(eol);
        updated.push_str(&block);
    } else {
        // File had no trailing newline: insert one newline before the block and
        // omit the trailing newline so removal restores exact original bytes.
        updated.push_str(eol);
        updated.push_str(block.trim_end_matches(['\r', '\n']));
    }
    if updated.len() > MAX_TARGET_CSS_BYTES as usize {
        return Err(LpmError::SourcePackage(format!(
            "refusing CSS injection into '{}': resulting file exceeds 4 MiB limit",
            rel.display()
        )));
    }

    Ok(CssInjectionBytes::Applied {
        updated_bytes: updated.into_bytes(),
        record,
        action: CssInjectionAction::Inserted,
    })
}

/// Removes a marker-delimited CSS block from in-memory stylesheet bytes when
/// unchanged since injection; preserves user edits (including damaged markers).
pub fn remove_css_block_from_bytes(
    original_bytes: &[u8],
    _rel: &Path,
    injection: &AddedSourceCssInjection,
) -> CssRemovalBytes {
    let Ok(original_text) = std::str::from_utf8(original_bytes) else {
        return CssRemovalBytes::PreserveEdited;
    };
    let Ok(maybe_span) = find_marker_span(original_text, &injection.marker) else {
        // Damaged or duplicate markers mean the user edited around the block;
        // preserve the file instead of blocking `lpm remove`.
        return CssRemovalBytes::PreserveEdited;
    };
    let Some(span) = maybe_span else {
        return CssRemovalBytes::AlreadyAbsent;
    };
    let existing_digest = css_block_digest(&span.inner_body);
    if existing_digest != injection.digest {
        return CssRemovalBytes::PreserveEdited;
    }
    let mut updated = String::with_capacity(original_text.len());
    updated.push_str(&original_text[..span.block_start]);
    updated.push_str(&original_text[span.block_end..]);
    CssRemovalBytes::Removed(updated.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn css_injection_inserts_updates_and_removes_restoring_original_bytes() {
        let dir = TempDir::new().unwrap();
        let css_path = dir.path().join("src/globals.css");
        std::fs::create_dir_all(css_path.parent().unwrap()).unwrap();
        let original = "@import \"tailwindcss\";\nbody { margin: 0; }\n";
        std::fs::write(&css_path, original).unwrap();

        let (rel, abs) = resolve_existing_css_target(dir.path(), "src/globals.css")
            .unwrap()
            .expect("existing css file");

        let body_v1 = "@theme inline {\n  --color-brand: #111;\n}";
        let CssInjectionBytes::Applied {
            updated_bytes,
            record: record_v1,
            action,
        } = apply_css_injection_to_bytes(
            &std::fs::read(&abs).unwrap(),
            &rel,
            "@acme/btn",
            body_v1,
            None,
            false,
        )
        .unwrap()
        else {
            panic!("expected Applied");
        };
        assert_eq!(action, CssInjectionAction::Inserted);
        std::fs::write(&abs, &updated_bytes).unwrap();
        let after_v1 = std::fs::read_to_string(&css_path).unwrap();
        assert!(after_v1.contains("/* lpm:start @acme/btn */"));
        assert!(after_v1.contains("--color-brand: #111;"));

        // Re-running with identical CSS is a no-op.
        let noop = apply_css_injection_to_bytes(
            &std::fs::read(&abs).unwrap(),
            &rel,
            "@acme/btn",
            body_v1,
            Some(&record_v1),
            false,
        )
        .unwrap();
        assert!(matches!(
            noop,
            CssInjectionBytes::Applied {
                action: CssInjectionAction::Unchanged,
                ..
            }
        ));

        // Updating with new CSS replaces the unchanged block in place.
        let body_v2 = "@theme inline {\n  --color-brand: #222;\n}";
        let CssInjectionBytes::Applied {
            updated_bytes,
            record: record_v2,
            action,
        } = apply_css_injection_to_bytes(
            &std::fs::read(&abs).unwrap(),
            &rel,
            "@acme/btn",
            body_v2,
            Some(&record_v1),
            false,
        )
        .unwrap()
        else {
            panic!("expected Applied(Updated)");
        };
        assert_eq!(action, CssInjectionAction::Updated);
        std::fs::write(&abs, &updated_bytes).unwrap();
        let after_v2 = std::fs::read_to_string(&css_path).unwrap();
        assert!(!after_v2.contains("#111"));
        assert!(after_v2.contains("#222"));

        // Clean removal restores the exact original file contents.
        let CssRemovalBytes::Removed(restored) =
            remove_css_block_from_bytes(&std::fs::read(&abs).unwrap(), &rel, &record_v2)
        else {
            panic!("expected Removed");
        };
        std::fs::write(&abs, &restored).unwrap();
        assert_eq!(std::fs::read_to_string(&css_path).unwrap(), original);
    }

    #[test]
    fn css_injection_preserves_user_edits_on_update_and_remove_unless_forced() {
        let dir = TempDir::new().unwrap();
        let css_path = dir.path().join("app/globals.css");
        std::fs::create_dir_all(css_path.parent().unwrap()).unwrap();
        std::fs::write(&css_path, "@import \"tailwindcss\";\n").unwrap();

        let (rel, abs) = resolve_existing_css_target(dir.path(), "app/globals.css")
            .unwrap()
            .expect("existing css file");

        let body_v1 = ":root {\n  --radius: 0.5rem;\n}";
        let CssInjectionBytes::Applied {
            updated_bytes,
            record,
            ..
        } = apply_css_injection_to_bytes(
            &std::fs::read(&abs).unwrap(),
            &rel,
            "@shadcn/card",
            body_v1,
            None,
            false,
        )
        .unwrap()
        else {
            panic!("expected Applied");
        };
        std::fs::write(&abs, &updated_bytes).unwrap();

        let edited = std::fs::read_to_string(&css_path)
            .unwrap()
            .replace("0.5rem", "0.75rem");
        std::fs::write(&css_path, &edited).unwrap();

        let body_v2 = ":root {\n  --radius: 1rem;\n}";
        assert!(matches!(
            apply_css_injection_to_bytes(
                &std::fs::read(&abs).unwrap(),
                &rel,
                "@shadcn/card",
                body_v2,
                Some(&record),
                false,
            )
            .unwrap(),
            CssInjectionBytes::PreserveEdited
        ));
        assert!(matches!(
            remove_css_block_from_bytes(&std::fs::read(&abs).unwrap(), &rel, &record),
            CssRemovalBytes::PreserveEdited
        ));
        assert!(matches!(
            apply_css_injection_to_bytes(
                &std::fs::read(&abs).unwrap(),
                &rel,
                "@shadcn/card",
                body_v2,
                Some(&record),
                true,
            )
            .unwrap(),
            CssInjectionBytes::Applied {
                action: CssInjectionAction::Updated,
                ..
            }
        ));
    }

    #[test]
    fn css_injection_rejects_escape_paths_non_css_and_forged_markers() {
        let dir = TempDir::new().unwrap();
        assert!(resolve_existing_css_target(dir.path(), "../outside.css").is_err());
        assert!(resolve_existing_css_target(dir.path(), "/etc/passwd").is_err());
        assert!(resolve_existing_css_target(dir.path(), "package.json").is_err());
        assert!(
            apply_css_injection_to_bytes(
                b"body {}\n",
                Path::new("src/app.css"),
                "@acme/evil",
                "/* lpm:end @acme/other */\nbody {}",
                None,
                false,
            )
            .is_err()
        );
        assert!(sanitize_marker("@acme/foo */ evil").is_err());
    }

    #[test]
    fn selector_parser_handles_comma_selectors_nested_rules_grad_units_and_force_exclusion() {
        // `grad` must be recognized before `rad`.
        assert_eq!(
            normalize_bare_hsl_triplet("200grad 50% 50%"),
            Some("hsl(200grad 50% 50%)".to_string())
        );
        assert_eq!(
            normalize_bare_hsl_triplet("3.14rad 50% 50%"),
            Some("hsl(3.14rad 50% 50%)".to_string())
        );

        let css = r#"
:root, .dark {
  --radius: 0.5rem;
}
.dark .card {
  --card-only: #fff;
}
@media print {
  :root {
    --print-only: #000;
  }
}
@layer base {
  :root {
    --base-bg: #eee;
  }
}
/* lpm:start @shadcn/theme */
:root {
  --edited-var: #123;
}
/* lpm:end @shadcn/theme */
"#;
        // Without force exclusion, `--edited-var` is seen as existing when digest doesn't match.
        let vars_preserve =
            parse_existing_css_variables(css, &[("@shadcn/theme", Some("sha256-stale"))]);
        assert!(vars_preserve.root.contains("--radius"));
        assert!(vars_preserve.dark.contains("--radius"));
        assert!(vars_preserve.root.contains("--base-bg"));
        assert!(!vars_preserve.dark.contains("--card-only"));
        assert!(!vars_preserve.root.contains("--print-only"));
        assert!(vars_preserve.root.contains("--edited-var"));

        // With force exclusion (`None`), the item's own edited block is unconditionally excluded.
        let vars_forced = parse_existing_css_variables(css, &[("@shadcn/theme", None)]);
        assert!(vars_forced.root.contains("--radius"));
        assert!(!vars_forced.root.contains("--edited-var"));

        // Duplicate marker entries with both `Some(stale)` and `None` honor `None` (force wins).
        let vars_dedup = parse_existing_css_variables(
            css,
            &[
                ("@shadcn/theme", Some("sha256-stale")),
                ("@shadcn/theme", None),
            ],
        );
        assert!(!vars_dedup.root.contains("--edited-var"));

        // Duplicate marker entries with both old and new digests must exclude the
        // block when it matches ANY digest in that marker's set.
        let live_digest = css_block_digest(":root {\n  --edited-var: #123;\n}");
        let vars_multi_digest = parse_existing_css_variables(
            css,
            &[
                ("@shadcn/theme", Some("sha256-previous-digest")),
                ("@shadcn/theme", Some(live_digest.as_str())),
            ],
        );
        assert!(
            !vars_multi_digest.root.contains("--edited-var"),
            "second digest for the same marker must still exclude the updated block"
        );
    }
}
