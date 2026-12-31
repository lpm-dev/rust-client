//! Format-preserving surgical JSON object editor.
//!
//! Edits string entries (and creates missing intermediate objects) by locating
//! exact byte spans in the original JSON source, preserving indentation
//! (spaces/tabs), line endings (`\r\n` vs `\n`), key ordering, UTF-8 BOM,
//! trailing newline presence, compact spacing, and untouched entries
//! byte-for-byte.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::Serialize as _;

use crate::utf8_bom::strip_utf8_bom_str;

const MAX_DETECTED_SPACE_INDENT: usize = 16;
const MAX_DETECTED_TAB_INDENT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct JsonStyle {
    has_bom: bool,
    compact: bool,
    indent: String,
    crlf: bool,
    trailing_newline: bool,
}

impl JsonStyle {
    fn detect(original: &str) -> Self {
        let has_bom = original.starts_with('\u{FEFF}');
        let stripped = strip_utf8_bom_str(original);
        let crlf = stripped
            .find('\n')
            .is_some_and(|idx| idx > 0 && stripped.as_bytes()[idx - 1] == b'\r');
        let trimmed = stripped.trim_end_matches(['\r', '\n']);
        let is_empty_object = trimmed
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .is_some_and(|inner| inner.trim().is_empty());
        if trimmed.is_empty() || is_empty_object {
            return Self {
                has_bom,
                compact: false,
                indent: "  ".to_string(),
                crlf,
                trailing_newline: true,
            };
        }
        let trailing_newline = stripped.ends_with('\n') || stripped.ends_with('\r');
        let compact = !trimmed.contains('\n') && !trimmed.contains('\r');
        let indent = if compact {
            "  ".to_string()
        } else {
            detect_bounded_indent(trimmed)
        };
        Self {
            has_bom,
            compact,
            indent,
            crlf,
            trailing_newline,
        }
    }
}

fn detect_bounded_indent(trimmed: &str) -> String {
    for line in trimmed.lines().skip(1) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with('\t') {
            let tabs = line
                .bytes()
                .take_while(|&b| b == b'\t')
                .count()
                .min(MAX_DETECTED_TAB_INDENT);
            return "\t".repeat(tabs.max(1));
        }
        if line.starts_with(' ') {
            let spaces = line
                .bytes()
                .take_while(|&b| b == b' ')
                .count()
                .min(MAX_DETECTED_SPACE_INDENT);
            return " ".repeat(spaces.max(1));
        }
    }
    "  ".to_string()
}

struct CrlfWriter<'a, W: std::io::Write + ?Sized> {
    inner: &'a mut W,
}

impl<W: std::io::Write + ?Sized> std::io::Write for CrlfWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut start = 0usize;
        for (idx, &byte) in buf.iter().enumerate() {
            if byte == b'\n' {
                if idx > start {
                    self.inner.write_all(&buf[start..idx])?;
                }
                self.inner.write_all(b"\r\n")?;
                start = idx + 1;
            }
        }
        if start < buf.len() {
            self.inner.write_all(&buf[start..])?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Write `value` as JSON matching the formatting style of `original`
/// (UTF-8 BOM, compact vs pretty layout, bounded space/tab indentation,
/// CRLF vs LF line endings, and trailing newline presence).
pub fn write_json_like_original<W: std::io::Write>(
    writer: &mut W,
    original: &str,
    value: &serde_json::Value,
) -> Result<(), serde_json::Error> {
    let style = JsonStyle::detect(original);
    if style.has_bom {
        writer
            .write_all("\u{FEFF}".as_bytes())
            .map_err(serde_json::Error::io)?;
    }
    if style.compact {
        serde_json::to_writer(&mut *writer, value)?;
    } else {
        let formatter = serde_json::ser::PrettyFormatter::with_indent(style.indent.as_bytes());
        if style.crlf {
            let mut crlf_writer = CrlfWriter { inner: writer };
            let mut serializer =
                serde_json::Serializer::with_formatter(&mut crlf_writer, formatter);
            value.serialize(&mut serializer)?;
        } else {
            let mut serializer = serde_json::Serializer::with_formatter(&mut *writer, formatter);
            value.serialize(&mut serializer)?;
        }
    }
    if style.trailing_newline {
        let eol: &[u8] = if style.crlf { b"\r\n" } else { b"\n" };
        writer.write_all(eol).map_err(serde_json::Error::io)?;
    }
    Ok(())
}

/// Format `value` as a JSON string matching the formatting style of `original`
/// (UTF-8 BOM, compact vs pretty layout, bounded space/tab indentation,
/// CRLF vs LF line endings, and trailing newline presence).
pub fn format_json_like_original(
    original: &str,
    value: &serde_json::Value,
) -> Result<String, serde_json::Error> {
    let mut buf = Vec::with_capacity(original.len().max(64));
    write_json_like_original(&mut buf, original, value)?;
    String::from_utf8(buf).map_err(|error| {
        serde_json::Error::io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonEditError(String);

impl JsonEditError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for JsonEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonEditError {}

/// Format-preserving handle over a JSON object document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonDocument {
    raw: String,
}

impl JsonDocument {
    /// Parse and validate a JSON object document while keeping its exact bytes.
    pub fn parse(raw: &str) -> Result<Self, JsonEditError> {
        let stripped = strip_utf8_bom_str(raw);
        serde_json::from_str::<serde::de::IgnoredAny>(stripped)
            .map_err(|error| JsonEditError::new(format!("invalid JSON document: {error}")))?;
        if !stripped.trim_start().starts_with('{') {
            return Err(JsonEditError::new(
                "JSON document root must be an object".to_string(),
            ));
        }
        Ok(Self {
            raw: raw.to_string(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn into_string(self) -> String {
        self.raw
    }

    /// Reject duplicate keys inside the object located at `path` (if present).
    /// Returns `Ok(())` when the path does not exist or has unique keys.
    pub fn ensure_unique_keys_at_path(&self, path: &[&str]) -> Result<(), JsonEditError> {
        let bom_len = self.raw.len() - strip_utf8_bom_str(&self.raw).len();
        let root = parse_root_object(&self.raw, bom_len)?;
        let mut current = &root;
        ensure_object_has_unique_keys(current)?;
        for &segment in path {
            let Some(entry) = current.entries.iter().find(|entry| entry.key == segment) else {
                return Ok(());
            };
            match &entry.value {
                JsonNode::Object(child) => {
                    ensure_object_has_unique_keys(child)?;
                    current = child;
                }
                _ => {
                    return Err(JsonEditError::new(format!(
                        "expected JSON object at `{segment}`"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Set the string value at `path` (e.g. `["dependencies", "react"]` or
    /// `["catalogs", "default", "react"]`), creating missing intermediate
    /// objects if needed.
    ///
    /// Returns `Ok(true)` if the document was modified, or `Ok(false)` if the
    /// key already held the exact same string value. Leaves the document
    /// untouched on any error.
    pub fn set_string_at_path(
        &mut self,
        path: &[&str],
        value: &str,
    ) -> Result<bool, JsonEditError> {
        self.set_strings_at_paths(&[(path, value)])
    }

    /// Apply a batch of string edits in a single parse and single linear string
    /// rewrite pass, validating the resulting document once before committing.
    ///
    /// Rejects non-object intermediates, existing non-string leaf values, and
    /// duplicate keys in traversed objects without mutating `self`.
    pub fn set_strings_at_paths(
        &mut self,
        edits: &[(&[&str], &str)],
    ) -> Result<bool, JsonEditError> {
        if edits.is_empty() {
            return Ok(false);
        }

        let bom_len = self.raw.len() - strip_utf8_bom_str(&self.raw).len();
        let root = parse_root_object(&self.raw, bom_len)?;
        let eol = detect_eol(&self.raw);
        let indent_unit = detect_indent_unit(&self.raw, &root);
        let root_is_compact = is_single_line_non_empty(&self.raw, &root);
        let root_colon_sep = detect_colon_sep(&self.raw, &root);

        let mut seen_paths: HashMap<&[&str], &str> = HashMap::with_capacity(edits.len());
        let mut key_indexes: HashMap<usize, HashMap<&str, usize>> = HashMap::new();
        let mut replacements: BTreeMap<(usize, usize), String> = BTreeMap::new();
        let mut insertions: BTreeMap<usize, ObjectInsertion<'_>> = BTreeMap::new();

        for &(path, value) in edits {
            if path.is_empty() {
                return Err(JsonEditError::new("JSON edit path must not be empty"));
            }
            if let Some(&prev_value) = seen_paths.get(path) {
                if prev_value != value {
                    return Err(JsonEditError::new(format!(
                        "conflicting JSON batch edit at `{}`",
                        path.join(".")
                    )));
                }
                continue;
            }
            seen_paths.insert(path, value);

            let mut current = &root;
            let mut enclosing: Option<&JsonObject> = None;
            let mut inherited_colon = root_colon_sep;
            let mut depth = 0usize;
            while depth + 1 < path.len() {
                let segment = path[depth];
                let entry_idx = lookup_unique_key(&mut key_indexes, current, segment)?;
                if let Some(idx) = entry_idx {
                    let entry = &current.entries[idx];
                    match &entry.value {
                        JsonNode::Object(child) => {
                            if !current.entries.is_empty() {
                                inherited_colon = detect_colon_sep(&self.raw, current);
                            }
                            enclosing = Some(current);
                            current = child;
                            depth += 1;
                        }
                        _ => {
                            return Err(JsonEditError::new(format!(
                                "cannot traverse non-object JSON key `{segment}`"
                            )));
                        }
                    }
                } else {
                    break;
                }
            }

            let leaf_key = path[depth];
            let leaf_idx = lookup_unique_key(&mut key_indexes, current, leaf_key)?;
            if depth + 1 == path.len()
                && let Some(idx) = leaf_idx
            {
                let entry = &current.entries[idx];
                match &entry.value {
                    JsonNode::String(existing) => {
                        if existing == value {
                            continue;
                        }
                        let encoded = encode_json_string(value)?;
                        replacements.insert(entry.value_span, encoded);
                        continue;
                    }
                    _ => {
                        return Err(JsonEditError::new(format!(
                            "refusing to overwrite non-string JSON value at `{leaf_key}`"
                        )));
                    }
                }
            }

            let remaining = &path[depth..];
            let entry_ins =
                insertions
                    .entry(current.open_brace)
                    .or_insert_with(|| ObjectInsertion {
                        object: current,
                        depth,
                        inherited_colon,
                        enclosing_single_line: enclosing.map_or(root_is_compact, |parent| {
                            is_single_line_non_empty(&self.raw, parent)
                        }),
                        tree: BTreeMap::new(),
                    });
            insert_into_tree(&mut entry_ins.tree, remaining, value)?;
        }

        if replacements.is_empty() && insertions.is_empty() {
            return Ok(false);
        }

        let mut spans: Vec<(usize, usize, String)> =
            Vec::with_capacity(replacements.len() + insertions.len());
        for ((start, end), replacement) in replacements {
            spans.push((start, end, replacement));
        }

        for ins in insertions.into_values() {
            let obj = ins.object;
            let colon_sep = if obj.entries.is_empty() {
                ins.inherited_colon
            } else {
                detect_colon_sep(&self.raw, obj)
            };
            let compact = is_single_line_non_empty(&self.raw, obj)
                || (obj.entries.is_empty() && (root_is_compact || ins.enclosing_single_line));

            if obj.entries.is_empty() {
                if compact {
                    let comma_sep = detect_compact_comma_sep(&self.raw, &root, colon_sep);
                    let formatted = format_compact_tree(&ins.tree, colon_sep, comma_sep)?;
                    spans.push((
                        obj.open_brace,
                        obj.close_brace + 1,
                        format!("{{{formatted}}}"),
                    ));
                } else {
                    let parent_indent = if ins.depth == 0 {
                        String::new()
                    } else {
                        line_indent_at(&self.raw, obj.open_brace)
                    };
                    let entry_indent = format!("{parent_indent}{indent_unit}");
                    let formatted = format_multiline_tree(
                        &ins.tree,
                        &entry_indent,
                        indent_unit,
                        colon_sep,
                        eol,
                    )?;
                    spans.push((
                        obj.open_brace,
                        obj.close_brace + 1,
                        format!("{{{eol}{entry_indent}{formatted}{eol}{parent_indent}}}"),
                    ));
                }
            } else if compact {
                let last = obj.entries.last().expect("checked non-empty");
                let comma_sep = detect_compact_comma_sep(&self.raw, obj, colon_sep);
                let formatted = format_compact_tree(&ins.tree, colon_sep, comma_sep)?;
                spans.push((
                    last.value_span.1,
                    last.value_span.1,
                    format!("{comma_sep}{formatted}"),
                ));
            } else {
                let last = obj.entries.last().expect("checked non-empty");
                let entry_indent = line_indent_at(&self.raw, last.key_span.0);
                let formatted =
                    format_multiline_tree(&ins.tree, &entry_indent, indent_unit, colon_sep, eol)?;
                spans.push((
                    last.value_span.1,
                    last.value_span.1,
                    format!(",{eol}{entry_indent}{formatted}"),
                ));
            }
        }

        spans.sort_by_key(|(start, end, _)| (*start, *end));
        let delta: isize = spans
            .iter()
            .map(|(start, end, text)| text.len() as isize - (end - start) as isize)
            .sum();
        let estimated_len = (self.raw.len() as isize + delta).max(0) as usize;
        let mut candidate = String::with_capacity(estimated_len);
        let mut cursor = 0usize;
        for (start, end, text) in spans {
            if start < cursor || end < start || end > self.raw.len() {
                return Err(JsonEditError::new(
                    "overlapping or out-of-bounds JSON edit span".to_string(),
                ));
            }
            candidate.push_str(&self.raw[cursor..start]);
            candidate.push_str(&text);
            cursor = end;
        }
        candidate.push_str(&self.raw[cursor..]);

        validate_json_document(&candidate)?;
        self.raw = candidate;
        Ok(true)
    }

    /// Set an arbitrary JSON value at `path` (e.g. `["lpm"]` or `["lpm", "overrides"]`),
    /// creating missing intermediate objects as needed while preserving every untouched
    /// line, indentation style, line ending, UTF-8 BOM, and one-line object verbatim.
    pub fn set_value_at_path(
        &mut self,
        path: &[&str],
        value: &serde_json::Value,
    ) -> Result<bool, JsonEditError> {
        if path.is_empty() {
            return Err(JsonEditError::new("JSON edit path must not be empty"));
        }

        let bom_len = self.raw.len() - strip_utf8_bom_str(&self.raw).len();
        let root = parse_root_object(&self.raw, bom_len)?;
        let eol = detect_eol(&self.raw);
        let indent_unit = detect_indent_unit(&self.raw, &root);
        let root_is_compact = is_single_line_non_empty(&self.raw, &root);
        let root_colon_sep = detect_colon_sep(&self.raw, &root);

        let mut key_indexes: HashMap<usize, HashMap<&str, usize>> = HashMap::new();
        let mut current = &root;
        let mut enclosing: Option<&JsonObject> = None;
        let mut inherited_colon = root_colon_sep;
        let mut depth = 0usize;

        while depth + 1 < path.len() {
            let segment = path[depth];
            let entry_idx = lookup_unique_key(&mut key_indexes, current, segment)?;
            if let Some(idx) = entry_idx {
                let entry = &current.entries[idx];
                match &entry.value {
                    JsonNode::Object(child) => {
                        if !current.entries.is_empty() {
                            inherited_colon = detect_colon_sep(&self.raw, current);
                        }
                        enclosing = Some(current);
                        current = child;
                        depth += 1;
                    }
                    _ => {
                        return Err(JsonEditError::new(format!(
                            "cannot traverse non-object JSON key `{segment}`"
                        )));
                    }
                }
            } else {
                break;
            }
        }

        let leaf_key = path[depth];
        let leaf_idx = lookup_unique_key(&mut key_indexes, current, leaf_key)?;
        let colon_sep = if current.entries.is_empty() {
            inherited_colon
        } else {
            detect_colon_sep(&self.raw, current)
        };
        let compact = is_single_line_non_empty(&self.raw, current)
            || (current.entries.is_empty()
                && (root_is_compact
                    || enclosing
                        .is_some_and(|parent| is_single_line_non_empty(&self.raw, parent))));
        let comma_sep = if current.entries.is_empty() {
            detect_compact_comma_sep(&self.raw, &root, colon_sep)
        } else {
            detect_compact_comma_sep(&self.raw, current, colon_sep)
        };

        let (start, end, replacement) = if depth + 1 == path.len()
            && let Some(idx) = leaf_idx
        {
            let entry = &current.entries[idx];
            if let Ok(existing) = serde_json::from_str::<serde_json::Value>(
                &self.raw[entry.value_span.0..entry.value_span.1],
            ) && &existing == value
            {
                return Ok(false);
            }
            let entry_indent = line_indent_at(&self.raw, entry.key_span.0);
            let formatted = format_json_value(
                value,
                &entry_indent,
                indent_unit,
                colon_sep,
                eol,
                compact,
                comma_sep,
            )?;
            (entry.value_span.0, entry.value_span.1, formatted)
        } else {
            let mut wrapped = value.clone();
            for &segment in path[depth + 1..].iter().rev() {
                let mut map = serde_json::Map::new();
                map.insert(segment.to_string(), wrapped);
                wrapped = serde_json::Value::Object(map);
            }
            let encoded_key = encode_json_string(leaf_key)?;
            if current.entries.is_empty() {
                if compact {
                    let formatted_val = format_json_value(
                        &wrapped,
                        "",
                        indent_unit,
                        colon_sep,
                        eol,
                        true,
                        comma_sep,
                    )?;
                    (
                        current.open_brace,
                        current.close_brace + 1,
                        format!("{{{encoded_key}{colon_sep}{formatted_val}}}"),
                    )
                } else {
                    let parent_indent = if depth == 0 {
                        String::new()
                    } else {
                        line_indent_at(&self.raw, current.open_brace)
                    };
                    let entry_indent = format!("{parent_indent}{indent_unit}");
                    let formatted_val = format_json_value(
                        &wrapped,
                        &entry_indent,
                        indent_unit,
                        colon_sep,
                        eol,
                        false,
                        comma_sep,
                    )?;
                    (
                        current.open_brace,
                        current.close_brace + 1,
                        format!(
                            "{{{eol}{entry_indent}{encoded_key}{colon_sep}{formatted_val}{eol}{parent_indent}}}"
                        ),
                    )
                }
            } else if compact {
                let last = current.entries.last().expect("checked non-empty");
                let formatted_val =
                    format_json_value(&wrapped, "", indent_unit, colon_sep, eol, true, comma_sep)?;
                (
                    last.value_span.1,
                    last.value_span.1,
                    format!("{comma_sep}{encoded_key}{colon_sep}{formatted_val}"),
                )
            } else {
                let last = current.entries.last().expect("checked non-empty");
                let entry_indent = line_indent_at(&self.raw, last.key_span.0);
                let formatted_val = format_json_value(
                    &wrapped,
                    &entry_indent,
                    indent_unit,
                    colon_sep,
                    eol,
                    false,
                    comma_sep,
                )?;
                (
                    last.value_span.1,
                    last.value_span.1,
                    format!(",{eol}{entry_indent}{encoded_key}{colon_sep}{formatted_val}"),
                )
            }
        };

        let mut candidate = String::with_capacity(self.raw.len() + replacement.len());
        candidate.push_str(&self.raw[..start]);
        candidate.push_str(&replacement);
        candidate.push_str(&self.raw[end..]);
        validate_json_document(&candidate)?;
        self.raw = candidate;
        Ok(true)
    }
}

fn format_json_value(
    value: &serde_json::Value,
    base_indent: &str,
    indent_unit: &str,
    colon_sep: &str,
    eol: &str,
    compact: bool,
    comma_sep: &str,
) -> Result<String, JsonEditError> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => serde_json::to_string(value)
            .map_err(|error| JsonEditError::new(format!("failed to encode JSON value: {error}"))),
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                return Ok("[]".to_string());
            }
            if compact {
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    parts.push(format_json_value(
                        item,
                        base_indent,
                        indent_unit,
                        colon_sep,
                        eol,
                        true,
                        comma_sep,
                    )?);
                }
                Ok(format!("[{}]", parts.join(comma_sep)))
            } else {
                let item_indent = format!("{base_indent}{indent_unit}");
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    parts.push(format_json_value(
                        item,
                        &item_indent,
                        indent_unit,
                        colon_sep,
                        eol,
                        false,
                        comma_sep,
                    )?);
                }
                Ok(format!(
                    "[{eol}{item_indent}{}{eol}{base_indent}]",
                    parts.join(&format!(",{eol}{item_indent}"))
                ))
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                return Ok("{}".to_string());
            }
            if compact {
                let mut parts = Vec::with_capacity(map.len());
                for (k, v) in map {
                    let encoded_key = encode_json_string(k)?;
                    let formatted_val = format_json_value(
                        v,
                        base_indent,
                        indent_unit,
                        colon_sep,
                        eol,
                        true,
                        comma_sep,
                    )?;
                    parts.push(format!("{encoded_key}{colon_sep}{formatted_val}"));
                }
                Ok(format!("{{{}}}", parts.join(comma_sep)))
            } else {
                let child_indent = format!("{base_indent}{indent_unit}");
                let mut parts = Vec::with_capacity(map.len());
                for (k, v) in map {
                    let encoded_key = encode_json_string(k)?;
                    let formatted_val = format_json_value(
                        v,
                        &child_indent,
                        indent_unit,
                        colon_sep,
                        eol,
                        false,
                        comma_sep,
                    )?;
                    parts.push(format!("{encoded_key}{colon_sep}{formatted_val}"));
                }
                Ok(format!(
                    "{{{eol}{child_indent}{}{eol}{base_indent}}}",
                    parts.join(&format!(",{eol}{child_indent}"))
                ))
            }
        }
    }
}

struct ObjectInsertion<'a> {
    object: &'a JsonObject,
    depth: usize,
    inherited_colon: &'a str,
    enclosing_single_line: bool,
    tree: BTreeMap<String, InsertNode>,
}

enum InsertNode {
    Leaf(String),
    Object(BTreeMap<String, InsertNode>),
}

fn insert_into_tree(
    tree: &mut BTreeMap<String, InsertNode>,
    path: &[&str],
    value: &str,
) -> Result<(), JsonEditError> {
    let key = path[0].to_string();
    if path.len() == 1 {
        match tree.get(&key) {
            Some(InsertNode::Object(_)) => {
                return Err(JsonEditError::new(format!(
                    "conflicting JSON batch edit at `{key}`"
                )));
            }
            _ => {
                tree.insert(key, InsertNode::Leaf(value.to_string()));
                return Ok(());
            }
        }
    }
    let child = tree
        .entry(key.clone())
        .or_insert_with(|| InsertNode::Object(BTreeMap::new()));
    match child {
        InsertNode::Object(map) => insert_into_tree(map, &path[1..], value),
        InsertNode::Leaf(_) => Err(JsonEditError::new(format!(
            "conflicting JSON batch edit at `{key}`"
        ))),
    }
}

fn validate_json_document(raw: &str) -> Result<(), JsonEditError> {
    serde_json::from_str::<serde::de::IgnoredAny>(strip_utf8_bom_str(raw))
        .map_err(|error| JsonEditError::new(format!("edited JSON failed validation: {error}")))?;
    Ok(())
}

fn lookup_unique_key<'a>(
    indexes: &mut HashMap<usize, HashMap<&'a str, usize>>,
    object: &'a JsonObject,
    key: &str,
) -> Result<Option<usize>, JsonEditError> {
    let index = match indexes.entry(object.open_brace) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(slot) => {
            let mut map = HashMap::with_capacity(object.entries.len());
            for (idx, entry) in object.entries.iter().enumerate() {
                if map.insert(entry.key.as_str(), idx).is_some() {
                    return Err(JsonEditError::new(format!(
                        "duplicate JSON key `{}` prevents unambiguous editing",
                        entry.key
                    )));
                }
            }
            slot.insert(map)
        }
    };
    Ok(index.get(key).copied())
}

fn ensure_object_has_unique_keys(object: &JsonObject) -> Result<(), JsonEditError> {
    let mut seen = HashSet::with_capacity(object.entries.len());
    for entry in &object.entries {
        if !seen.insert(entry.key.as_str()) {
            return Err(JsonEditError::new(format!(
                "duplicate JSON key `{}` prevents unambiguous editing",
                entry.key
            )));
        }
    }
    Ok(())
}

fn encode_json_string(value: &str) -> Result<String, JsonEditError> {
    serde_json::to_string(value)
        .map_err(|error| JsonEditError::new(format!("failed to encode JSON string: {error}")))
}

fn detect_eol(raw: &str) -> &'static str {
    if raw.contains("\r\n") { "\r\n" } else { "\n" }
}

fn detect_indent_unit<'a>(raw: &'a str, root: &JsonObject) -> &'a str {
    for entry in &root.entries {
        let indent = line_indent_slice(raw, entry.key_span.0);
        if !indent.is_empty() {
            return indent;
        }
    }
    "  "
}

fn detect_colon_sep<'a>(raw: &'a str, object: &JsonObject) -> &'a str {
    if let Some(last) = object.entries.last() {
        let slice = &raw[last.colon..last.value_span.0];
        if !slice.contains('\n') && !slice.contains('\r') && slice.starts_with(':') {
            return slice;
        }
    }
    ": "
}

fn detect_compact_comma_sep<'a>(raw: &'a str, object: &JsonObject, colon_sep: &str) -> &'a str {
    if object.entries.len() >= 2 {
        let prev = &object.entries[object.entries.len() - 2];
        let next = &object.entries[object.entries.len() - 1];
        let gap = &raw[prev.value_span.1..next.key_span.0];
        if !gap.contains('\n') && !gap.contains('\r') && gap.starts_with(',') {
            return gap;
        }
    }
    if colon_sep == ":" { "," } else { ", " }
}

fn is_single_line_non_empty(raw: &str, object: &JsonObject) -> bool {
    !object.entries.is_empty() && !raw[object.open_brace..=object.close_brace].contains('\n')
}

fn line_indent_slice(raw: &str, byte_pos: usize) -> &str {
    let prefix = &raw[..byte_pos];
    let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
    let line_prefix = &raw[line_start..byte_pos];
    let ws_len = line_prefix
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    &line_prefix[..ws_len]
}

fn line_indent_at(raw: &str, byte_pos: usize) -> String {
    line_indent_slice(raw, byte_pos).to_string()
}

fn format_multiline_tree(
    tree: &BTreeMap<String, InsertNode>,
    entry_indent: &str,
    indent_unit: &str,
    colon_sep: &str,
    eol: &str,
) -> Result<String, JsonEditError> {
    let mut parts = Vec::with_capacity(tree.len());
    for (key, node) in tree {
        let encoded_key = encode_json_string(key)?;
        match node {
            InsertNode::Leaf(value) => {
                let encoded_val = encode_json_string(value)?;
                parts.push(format!("{encoded_key}{colon_sep}{encoded_val}"));
            }
            InsertNode::Object(children) => {
                let child_indent = format!("{entry_indent}{indent_unit}");
                let inner =
                    format_multiline_tree(children, &child_indent, indent_unit, colon_sep, eol)?;
                parts.push(format!(
                    "{encoded_key}{colon_sep}{{{eol}{child_indent}{inner}{eol}{entry_indent}}}"
                ));
            }
        }
    }
    Ok(parts.join(&format!(",{eol}{entry_indent}")))
}

fn format_compact_tree(
    tree: &BTreeMap<String, InsertNode>,
    colon_sep: &str,
    comma_sep: &str,
) -> Result<String, JsonEditError> {
    let mut parts = Vec::with_capacity(tree.len());
    for (key, node) in tree {
        let encoded_key = encode_json_string(key)?;
        match node {
            InsertNode::Leaf(value) => {
                let encoded_val = encode_json_string(value)?;
                parts.push(format!("{encoded_key}{colon_sep}{encoded_val}"));
            }
            InsertNode::Object(children) => {
                let inner = format_compact_tree(children, colon_sep, comma_sep)?;
                parts.push(format!("{encoded_key}{colon_sep}{{{inner}}}"));
            }
        }
    }
    Ok(parts.join(comma_sep))
}

#[derive(Debug)]
struct JsonObject {
    open_brace: usize,
    close_brace: usize,
    entries: Vec<JsonObjectEntry>,
}

#[derive(Debug)]
struct JsonObjectEntry {
    key: String,
    key_span: (usize, usize),
    colon: usize,
    value_span: (usize, usize),
    value: JsonNode,
}

#[derive(Debug)]
enum JsonNode {
    Object(JsonObject),
    String(String),
    Other,
}

const MAX_JSON_NESTING_DEPTH: usize = 128;

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, start: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: start,
            depth: 0,
        }
    }

    fn enter_nested(&mut self) -> Result<(), JsonEditError> {
        self.depth += 1;
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(JsonEditError::new(
                "JSON nesting depth exceeds recursion limit".to_string(),
            ));
        }
        Ok(())
    }

    fn leave_nested(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_object(&mut self) -> Result<JsonObject, JsonEditError> {
        self.enter_nested()?;
        let result = self.parse_object_inner();
        self.leave_nested();
        result
    }

    fn parse_object_inner(&mut self) -> Result<JsonObject, JsonEditError> {
        self.skip_ws();
        let open_brace = self.pos;
        if self.peek() != Some(b'{') {
            return Err(JsonEditError::new("expected `{` while parsing JSON object"));
        }
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let close_brace = self.pos;
            self.pos += 1;
            return Ok(JsonObject {
                open_brace,
                close_brace,
                entries,
            });
        }
        loop {
            self.skip_ws();
            let (key_span, key) = self.parse_string()?;
            self.skip_ws();
            let colon = self.pos;
            if self.peek() != Some(b':') {
                return Err(JsonEditError::new("expected `:` after JSON object key"));
            }
            self.pos += 1;
            self.skip_ws();
            let value_start = self.pos;
            let value = self.parse_value()?;
            let value_end = self.pos;
            entries.push(JsonObjectEntry {
                key,
                key_span,
                colon,
                value_span: (value_start, value_end),
                value,
            });
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    let close_brace = self.pos;
                    self.pos += 1;
                    return Ok(JsonObject {
                        open_brace,
                        close_brace,
                        entries,
                    });
                }
                _ => {
                    return Err(JsonEditError::new(
                        "expected `,` or `}` in JSON object".to_string(),
                    ));
                }
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonNode, JsonEditError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => Ok(JsonNode::Object(self.parse_object()?)),
            Some(b'"') => {
                let (_, decoded) = self.parse_string()?;
                Ok(JsonNode::String(decoded))
            }
            Some(b'[') => {
                self.skip_array()?;
                Ok(JsonNode::Other)
            }
            Some(_) => {
                self.parse_primitive()?;
                Ok(JsonNode::Other)
            }
            None => Err(JsonEditError::new(
                "unexpected EOF while parsing JSON value",
            )),
        }
    }

    fn skip_value(&mut self) -> Result<(), JsonEditError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.skip_object(),
            Some(b'[') => self.skip_array(),
            Some(b'"') => self.skip_string(),
            Some(_) => self.parse_primitive(),
            None => Err(JsonEditError::new(
                "unexpected EOF while parsing JSON value",
            )),
        }
    }

    fn skip_object(&mut self) -> Result<(), JsonEditError> {
        self.enter_nested()?;
        let result = self.skip_object_inner();
        self.leave_nested();
        result
    }

    fn skip_object_inner(&mut self) -> Result<(), JsonEditError> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            self.skip_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonEditError::new("expected `:` after JSON object key"));
            }
            self.pos += 1;
            self.skip_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(JsonEditError::new(
                        "expected `,` or `}` in JSON object".to_string(),
                    ));
                }
            }
        }
    }

    fn skip_array(&mut self) -> Result<(), JsonEditError> {
        self.enter_nested()?;
        let result = self.skip_array_inner();
        self.leave_nested();
        result
    }

    fn skip_array_inner(&mut self) -> Result<(), JsonEditError> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(JsonEditError::new(
                        "expected `,` or `]` in JSON array".to_string(),
                    ));
                }
            }
        }
    }

    fn skip_string(&mut self) -> Result<(), JsonEditError> {
        if self.peek() != Some(b'"') {
            return Err(JsonEditError::new("expected `\"` to start JSON string"));
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => {
                    self.pos += 2;
                    if self.pos > self.bytes.len() {
                        return Err(JsonEditError::new("unterminated escape in JSON string"));
                    }
                }
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => self.pos += 1,
            }
        }
        Err(JsonEditError::new("unterminated JSON string literal"))
    }

    fn parse_string(&mut self) -> Result<((usize, usize), String), JsonEditError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(JsonEditError::new("expected `\"` to start JSON string"));
        }
        self.pos += 1;
        let mut saw_escape = false;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => {
                    saw_escape = true;
                    self.pos += 2;
                    if self.pos > self.bytes.len() {
                        return Err(JsonEditError::new("unterminated escape in JSON string"));
                    }
                }
                b'"' => {
                    self.pos += 1;
                    let end = self.pos;
                    let decoded = if saw_escape {
                        serde_json::from_str::<String>(&self.src[start..end]).map_err(|error| {
                            JsonEditError::new(format!("invalid JSON string literal: {error}"))
                        })?
                    } else {
                        self.src[start + 1..end - 1].to_string()
                    };
                    return Ok(((start, end), decoded));
                }
                _ => self.pos += 1,
            }
        }
        Err(JsonEditError::new("unterminated JSON string literal"))
    }

    fn parse_primitive(&mut self) -> Result<(), JsonEditError> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']' => break,
                _ => self.pos += 1,
            }
        }
        if self.pos == start {
            return Err(JsonEditError::new("unexpected token in JSON primitive"));
        }
        Ok(())
    }
}

fn parse_root_object(raw: &str, start: usize) -> Result<JsonObject, JsonEditError> {
    let mut parser = Parser::new(raw, start);
    let obj = parser.parse_object()?;
    parser.skip_ws();
    if parser.pos != raw.len() {
        return Err(JsonEditError::new(
            "trailing non-whitespace characters in JSON document",
        ));
    }
    Ok(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_four_space_indent_crlf_key_order_and_no_trailing_newline() {
        let input = "{\r\n    \"z\": 1,\r\n    \"dependencies\": {\r\n        \"react\": \"^18.2.0\",\r\n        \"lodash\": \"^4.17.21\"\r\n    },\r\n    \"a\": true\r\n}";
        let mut doc = JsonDocument::parse(input).unwrap();
        assert!(
            doc.set_string_at_path(&["dependencies", "react"], "catalog:")
                .unwrap()
        );
        let expected = "{\r\n    \"z\": 1,\r\n    \"dependencies\": {\r\n        \"react\": \"catalog:\",\r\n        \"lodash\": \"^4.17.21\"\r\n    },\r\n    \"a\": true\r\n}";
        assert_eq!(doc.as_str(), expected);
        assert!(
            !doc.set_string_at_path(&["dependencies", "react"], "catalog:")
                .unwrap()
        );
        assert_eq!(doc.as_str(), expected);
    }

    #[test]
    fn preserves_tab_indent_utf8_bom_and_trailing_newline_when_creating_nested_catalogs() {
        let input = "\u{FEFF}{\n\t\"name\": \"monorepo\",\n\t\"private\": true\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        assert!(
            doc.set_strings_at_paths(&[
                (&["catalogs", "default", "@scope/pkg"], "^2.1.0"),
                (&["catalogs", "default", "zod"], "^3.23.0"),
            ])
            .unwrap()
        );
        let expected = "\u{FEFF}{\n\t\"name\": \"monorepo\",\n\t\"private\": true,\n\t\"catalogs\": {\n\t\t\"default\": {\n\t\t\t\"@scope/pkg\": \"^2.1.0\",\n\t\t\t\"zod\": \"^3.23.0\"\n\t\t}\n\t}\n}\n";
        assert_eq!(doc.as_str(), expected);
    }

    #[test]
    fn expands_empty_catalogs_object_cleanly() {
        let input = "{\n  \"name\": \"repo\",\n  \"catalogs\": {}\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        assert!(
            doc.set_string_at_path(&["catalogs", "default", "react"], "^19.0.0")
                .unwrap()
        );
        let expected = "{\n  \"name\": \"repo\",\n  \"catalogs\": {\n    \"default\": {\n      \"react\": \"^19.0.0\"\n    }\n  }\n}\n";
        assert_eq!(doc.as_str(), expected);
    }

    #[test]
    fn edits_compact_single_line_object_preserving_tight_commas() {
        let input = "{\"name\":\"app\",\"dependencies\":{\"react\":\"^18.2.0\"}}";
        let mut doc = JsonDocument::parse(input).unwrap();
        assert!(
            doc.set_strings_at_paths(&[
                (&["dependencies", "react"], "catalog:"),
                (&["catalogs", "default", "react"], "^18.2.0"),
            ])
            .unwrap()
        );
        assert_eq!(
            doc.as_str(),
            "{\"name\":\"app\",\"dependencies\":{\"react\":\"catalog:\"},\"catalogs\":{\"default\":{\"react\":\"^18.2.0\"}}}"
        );
    }

    #[test]
    fn rejects_non_object_intermediate_without_mutating() {
        let input = "{\n  \"catalogs\": \"invalid\"\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let err = doc
            .set_string_at_path(&["catalogs", "default", "react"], "^18.0.0")
            .unwrap_err();
        assert!(err.to_string().contains("non-object"));
        assert_eq!(doc.as_str(), input);
    }

    #[test]
    fn rejects_non_string_leaf_value_without_mutating() {
        let input = "{\n  \"catalogs\": {\n    \"default\": {\n      \"react\": { \"version\": \"^18.0.0\" }\n    }\n  }\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let err = doc
            .set_string_at_path(&["catalogs", "default", "react"], "^19.0.0")
            .unwrap_err();
        assert!(err.to_string().contains("non-string"));
        assert_eq!(doc.as_str(), input);
    }

    #[test]
    fn rejects_duplicate_keys_including_unicode_escapes_without_mutating() {
        let input = "{\n  \"dependencies\": {\n    \"react\": \"^18.0.0\",\n    \"\\u0072eact\": \"^19.0.0\"\n  }\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let err = doc
            .set_string_at_path(&["dependencies", "react"], "catalog:")
            .unwrap_err();
        assert!(err.to_string().contains("duplicate"));
        assert_eq!(doc.as_str(), input);
    }

    #[test]
    fn rejects_conflicting_duplicate_batch_edit_paths_without_mutating() {
        let input = "{\n  \"dependencies\": {\n    \"react\": \"^18.0.0\"\n  }\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let err = doc
            .set_strings_at_paths(&[
                (&["dependencies", "react"], "^19.0.0"),
                (&["dependencies", "react"], "^18.0.0"),
            ])
            .unwrap_err();
        assert!(err.to_string().contains("conflicting"));
        assert_eq!(doc.as_str(), input);
    }

    #[test]
    fn empty_nested_object_inherits_compact_colon_and_single_line_parent_style() {
        let compact = "{\"name\":\"repo\",\"catalogs\":{}}";
        let mut doc = JsonDocument::parse(compact).unwrap();
        assert!(
            doc.set_string_at_path(&["catalogs", "default", "react"], "^18.0.0")
                .unwrap()
        );
        assert_eq!(
            doc.as_str(),
            "{\"name\":\"repo\",\"catalogs\":{\"default\":{\"react\":\"^18.0.0\"}}}"
        );

        let inline_nested = "{\n  \"catalogs\": {\"default\": {}}\n}\n";
        let mut doc2 = JsonDocument::parse(inline_nested).unwrap();
        assert!(
            doc2.set_string_at_path(&["catalogs", "default", "react"], "^18.0.0")
                .unwrap()
        );
        assert_eq!(
            doc2.as_str(),
            "{\n  \"catalogs\": {\"default\": {\"react\": \"^18.0.0\"}}\n}\n"
        );
    }

    #[test]
    fn rejects_deeply_nested_json_without_stack_overflow() {
        let depth = 500;
        let mut raw = String::from("{\"nested\":");
        for _ in 0..depth {
            raw.push('[');
        }
        for _ in 0..depth {
            raw.push(']');
        }
        raw.push('}');
        let mut doc = JsonDocument::parse(&raw).unwrap();
        let err = doc
            .set_string_at_path(&["dependencies", "react"], "^18.0.0")
            .unwrap_err();
        assert!(err.to_string().contains("recursion limit"));
        assert_eq!(doc.as_str(), raw);
    }

    #[test]
    fn format_json_like_original_preserves_indent_eol_bom_compact_and_trailing_newline() {
        let value = serde_json::json!({
            "name": "demo",
            "version": "1.0.1"
        });

        let four_spaces = "{\n    \"name\": \"demo\",\n    \"version\": \"1.0.0\"\n}\n";
        let out_four = format_json_like_original(four_spaces, &value).unwrap();
        assert_eq!(
            out_four,
            "{\n    \"name\": \"demo\",\n    \"version\": \"1.0.1\"\n}\n"
        );

        let tabs_crlf_bom_no_eol =
            "\u{FEFF}{\r\n\t\"name\": \"demo\",\r\n\t\"version\": \"1.0.0\"\r\n}";
        let out_tabs = format_json_like_original(tabs_crlf_bom_no_eol, &value).unwrap();
        assert_eq!(
            out_tabs,
            "\u{FEFF}{\r\n\t\"name\": \"demo\",\r\n\t\"version\": \"1.0.1\"\r\n}"
        );

        let compact = "{\"name\":\"demo\",\"version\":\"1.0.0\"}";
        let out_compact = format_json_like_original(compact, &value).unwrap();
        assert_eq!(out_compact, "{\"name\":\"demo\",\"version\":\"1.0.1\"}");
    }

    #[test]
    fn set_value_at_path_preserves_tabs_crlf_bom_and_one_line_objects_verbatim() {
        let input = "\u{FEFF}{\r\n\t\"name\": \"demo\",\r\n\t\"scripts\": { \"build\": \"tsc\", \"test\": \"vitest\" },\r\n\t\"pnpm\": {\r\n\t\t\"overrides\": { \"foo\": \"1.0.0\" }\r\n\t}\r\n}\r\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let lpm_block = serde_json::json!({
            "overrides": { "foo": "1.0.0" },
            "audit": { "ignore": ["GHSA-1234"] }
        });
        assert!(doc.set_value_at_path(&["lpm"], &lpm_block).unwrap());
        let out = doc.as_str();
        assert!(out.starts_with('\u{FEFF}'), "must preserve UTF-8 BOM");
        assert!(
            out.contains("\t\"scripts\": { \"build\": \"tsc\", \"test\": \"vitest\" },\r\n"),
            "must preserve untouched one-line objects verbatim:\n{out}"
        );
        assert!(
            out.contains("\t\"pnpm\": {\r\n\t\t\"overrides\": { \"foo\": \"1.0.0\" }\r\n\t},\r\n"),
            "must preserve untouched pnpm block verbatim:\n{out}"
        );
        assert!(
            out.contains("\t\"lpm\": {\r\n\t\t\"overrides\": {\r\n\t\t\t\"foo\": \"1.0.0\"\r\n\t\t},\r\n\t\t\"audit\": {\r\n\t\t\t\"ignore\": [\r\n\t\t\t\t\"GHSA-1234\"\r\n\t\t\t]\r\n\t\t}\r\n\t}\r\n"),
            "inserted lpm block must use tab indentation and CRLF:\n{out}"
        );
        assert!(!out.contains("\n\n"));
        let stripped = strip_utf8_bom_str(out);
        assert!(!stripped.replace("\r\n", "").contains('\n'), "no bare LF");
        assert!(out.ends_with("\r\n"));
        let parsed: serde_json::Value = serde_json::from_str(stripped).unwrap();
        assert_eq!(parsed["lpm"], lpm_block);
    }

    #[test]
    fn set_value_at_path_updates_existing_object_and_is_noop_when_unchanged() {
        let input = "{\n    \"name\": \"demo\",\n    \"lpm\": {\n        \"linker\": \"isolated\"\n    }\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let unchanged = serde_json::json!({ "linker": "isolated" });
        assert!(!doc.set_value_at_path(&["lpm"], &unchanged).unwrap());
        assert_eq!(doc.as_str(), input);

        let updated = serde_json::json!({ "linker": "hoisted" });
        assert!(doc.set_value_at_path(&["lpm"], &updated).unwrap());
        assert_eq!(
            doc.as_str(),
            "{\n    \"name\": \"demo\",\n    \"lpm\": {\n        \"linker\": \"hoisted\"\n    }\n}\n"
        );
    }
}
