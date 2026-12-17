//! Format-preserving surgical JSON object editor.
//!
//! Edits string entries (and creates missing intermediate objects) by locating
//! exact byte spans in the original JSON source, preserving indentation
//! (spaces/tabs), line endings (`\r\n` vs `\n`), key ordering, UTF-8 BOM,
//! trailing newline presence, and untouched entries byte-for-byte.

use std::collections::HashSet;
use std::fmt;

use crate::utf8_bom::strip_utf8_bom_str;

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
        let value: serde_json::Value = serde_json::from_str(stripped)
            .map_err(|error| JsonEditError::new(format!("invalid JSON document: {error}")))?;
        if !value.is_object() {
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

    /// Set the string value at `path` (e.g. `["dependencies", "react"]` or
    /// `["catalogs", "default", "react"]`), creating missing intermediate
    /// objects if needed.
    ///
    /// Returns `Ok(true)` if the document was modified, or `Ok(false)` if the
    /// key already held the exact same string value.
    pub fn set_string_at_path(
        &mut self,
        path: &[&str],
        value: &str,
    ) -> Result<bool, JsonEditError> {
        if path.is_empty() {
            return Err(JsonEditError::new("JSON edit path must not be empty"));
        }

        let bom_len = self.raw.len() - strip_utf8_bom_str(&self.raw).len();
        let root = parse_root_object(&self.raw, bom_len)?;
        let eol = detect_eol(&self.raw);
        let indent_unit = detect_indent_unit(&self.raw, &root);

        let mut current = &root;
        let mut depth = 0usize;
        while depth + 1 < path.len() {
            let segment = path[depth];
            ensure_no_duplicate_keys(current, segment)?;
            if let Some(entry) = current.entries.iter().find(|entry| entry.key == segment) {
                match &entry.value {
                    JsonNode::Object(child) => {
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
        ensure_no_duplicate_keys(current, leaf_key)?;
        if depth + 1 == path.len()
            && let Some(entry) = current.entries.iter().find(|entry| entry.key == leaf_key)
        {
            if let JsonNode::String(existing) = &entry.value
                && existing == value
            {
                return Ok(false);
            }
            let encoded = encode_json_string(value)?;
            self.raw
                .replace_range(entry.value_span.0..entry.value_span.1, &encoded);
            self.validate_post_edit()?;
            return Ok(true);
        }

        let remaining = &path[depth..];
        let encoded_leaf = encode_json_string(value)?;
        let colon_sep = detect_colon_sep(&self.raw, current);
        let closing_indent = line_indent_at(&self.raw, current.close_brace);
        let compact = is_single_line_non_empty(&self.raw, current);

        if current.entries.is_empty() {
            let parent_indent = if depth == 0 {
                String::new()
            } else {
                line_indent_at(&self.raw, current.open_brace)
            };
            let entry_indent = format!("{parent_indent}{indent_unit}");
            let formatted = format_nested_entry(
                remaining,
                &encoded_leaf,
                &entry_indent,
                indent_unit,
                colon_sep,
                eol,
            )?;
            let replacement = format!("{{{eol}{entry_indent}{formatted}{eol}{parent_indent}}}");
            self.raw
                .replace_range(current.open_brace..=current.close_brace, &replacement);
        } else if compact {
            let last = current.entries.last().expect("checked non-empty");
            let formatted = format_compact_nested_entry(remaining, &encoded_leaf, colon_sep)?;
            let insertion = format!(", {formatted}");
            self.raw.insert_str(last.value_span.1, &insertion);
        } else {
            let last = current.entries.last().expect("checked non-empty");
            let entry_indent = line_indent_at(&self.raw, last.key_span.0);
            let formatted = format_nested_entry(
                remaining,
                &encoded_leaf,
                &entry_indent,
                indent_unit,
                colon_sep,
                eol,
            )?;
            let insertion = format!(",{eol}{entry_indent}{formatted}");
            let _ = closing_indent;
            self.raw.insert_str(last.value_span.1, &insertion);
        }

        self.validate_post_edit()?;
        Ok(true)
    }

    fn validate_post_edit(&self) -> Result<(), JsonEditError> {
        serde_json::from_str::<serde_json::Value>(strip_utf8_bom_str(&self.raw)).map_err(
            |error| JsonEditError::new(format!("edited JSON failed validation: {error}")),
        )?;
        Ok(())
    }
}

fn ensure_no_duplicate_keys(object: &JsonObject, target_key: &str) -> Result<(), JsonEditError> {
    let mut seen = HashSet::with_capacity(object.entries.len());
    for entry in &object.entries {
        if !seen.insert(entry.key.as_str()) && entry.key == target_key {
            return Err(JsonEditError::new(format!(
                "duplicate JSON key `{target_key}` prevents unambiguous editing"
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

fn format_nested_entry(
    remaining: &[&str],
    encoded_leaf: &str,
    entry_indent: &str,
    indent_unit: &str,
    colon_sep: &str,
    eol: &str,
) -> Result<String, JsonEditError> {
    let encoded_key = encode_json_string(remaining[0])?;
    if remaining.len() == 1 {
        return Ok(format!("{encoded_key}{colon_sep}{encoded_leaf}"));
    }
    let child_indent = format!("{entry_indent}{indent_unit}");
    let inner = format_nested_entry(
        &remaining[1..],
        encoded_leaf,
        &child_indent,
        indent_unit,
        colon_sep,
        eol,
    )?;
    Ok(format!(
        "{encoded_key}{colon_sep}{{{eol}{child_indent}{inner}{eol}{entry_indent}}}"
    ))
}

fn format_compact_nested_entry(
    remaining: &[&str],
    encoded_leaf: &str,
    colon_sep: &str,
) -> Result<String, JsonEditError> {
    let encoded_key = encode_json_string(remaining[0])?;
    if remaining.len() == 1 {
        return Ok(format!("{encoded_key}{colon_sep}{encoded_leaf}"));
    }
    let inner = format_compact_nested_entry(&remaining[1..], encoded_leaf, colon_sep)?;
    Ok(format!("{encoded_key}{colon_sep}{{{inner}}}"))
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

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, start: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: start,
        }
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
                self.parse_array()?;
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

    fn parse_array(&mut self) -> Result<(), JsonEditError> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            let _ = self.parse_value()?;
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

    fn parse_string(&mut self) -> Result<((usize, usize), String), JsonEditError> {
        let start = self.pos;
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
                    let end = self.pos;
                    let decoded: String =
                        serde_json::from_str(&self.src[start..end]).map_err(|error| {
                            JsonEditError::new(format!("invalid JSON string literal: {error}"))
                        })?;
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
        // Second call is an exact no-op.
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
            doc.set_string_at_path(&["catalogs", "default", "@scope/pkg"], "^2.1.0")
                .unwrap()
        );
        assert!(
            doc.set_string_at_path(&["catalogs", "default", "zod"], "^3.23.0")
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
    fn edits_compact_single_line_object_without_reformatting() {
        let input = "{\"name\":\"app\",\"dependencies\":{\"react\":\"^18.2.0\"}}";
        let mut doc = JsonDocument::parse(input).unwrap();
        assert!(
            doc.set_string_at_path(&["dependencies", "react"], "catalog:")
                .unwrap()
        );
        assert!(
            doc.set_string_at_path(&["catalogs", "default", "react"], "^18.2.0")
                .unwrap()
        );
        assert_eq!(
            doc.as_str(),
            "{\"name\":\"app\",\"dependencies\":{\"react\":\"catalog:\"}, \"catalogs\":{\"default\":{\"react\":\"^18.2.0\"}}}"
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
    fn rejects_duplicate_keys_in_edited_object() {
        let input = "{\n  \"dependencies\": {\n    \"react\": \"^18.0.0\",\n    \"react\": \"^19.0.0\"\n  }\n}\n";
        let mut doc = JsonDocument::parse(input).unwrap();
        let err = doc
            .set_string_at_path(&["dependencies", "react"], "catalog:")
            .unwrap_err();
        assert!(err.to_string().contains("duplicate"));
        assert_eq!(doc.as_str(), input);
    }
}
