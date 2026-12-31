//! Shadcn registry item and registry index schema types aligned with
//! `https://ui.shadcn.com/schema/registry-item.json` and `registries.json`.

use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Item categories defined by `https://ui.shadcn.com/schema/registry-item.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryItemType {
    #[serde(rename = "registry:ui")]
    Ui,
    #[serde(rename = "registry:component")]
    Component,
    #[serde(rename = "registry:hook")]
    Hook,
    #[serde(rename = "registry:lib")]
    Lib,
    #[serde(rename = "registry:block")]
    Block,
    #[serde(rename = "registry:page")]
    Page,
    #[serde(rename = "registry:file")]
    File,
    #[serde(rename = "registry:item")]
    Item,
    #[serde(rename = "registry:example")]
    Example,
    #[serde(rename = "registry:theme")]
    Theme,
    #[serde(rename = "registry:style")]
    Style,
    #[serde(rename = "registry:base")]
    Base,
    #[serde(rename = "registry:font")]
    Font,
    #[serde(other)]
    Unknown,
}

impl RegistryItemType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ui => "registry:ui",
            Self::Component => "registry:component",
            Self::Hook => "registry:hook",
            Self::Lib => "registry:lib",
            Self::Block => "registry:block",
            Self::Page => "registry:page",
            Self::File => "registry:file",
            Self::Item => "registry:item",
            Self::Example => "registry:example",
            Self::Theme => "registry:theme",
            Self::Style => "registry:style",
            Self::Base => "registry:base",
            Self::Font => "registry:font",
            Self::Unknown => "unknown",
        }
    }

    pub const fn requires_shadcn_init(&self) -> bool {
        matches!(self, Self::Theme | Self::Style | Self::Base | Self::Font)
    }
}

/// A file entry inside a shadcn `registry-item.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryItemFile {
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(rename = "type")]
    pub file_type: RegistryItemType,
    #[serde(default)]
    pub target: Option<String>,
}

/// Tailwind CSS variables block in `registry-item.json`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryCssVars {
    #[serde(default)]
    pub theme: BTreeMap<String, String>,
    #[serde(default)]
    pub light: BTreeMap<String, String>,
    #[serde(default)]
    pub dark: BTreeMap<String, String>,
}

impl RegistryCssVars {
    pub fn is_empty(&self) -> bool {
        self.theme.is_empty() && self.light.is_empty() && self.dark.is_empty()
    }
}

/// Tailwind v3 configuration block in `registry-item.json`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryTailwind {
    #[serde(default)]
    pub config: Option<serde_json::Value>,
}

impl RegistryTailwind {
    pub fn is_empty(&self) -> bool {
        match &self.config {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::Object(map)) => map.is_empty(),
            Some(_) => false,
        }
    }
}

/// Parsed shadcn `registry-item.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryItem {
    pub name: String,
    #[serde(rename = "type")]
    pub item_type: RegistryItemType,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub dev_dependencies: Vec<String>,
    #[serde(default)]
    pub registry_dependencies: Vec<String>,
    #[serde(default)]
    pub files: Vec<RegistryItemFile>,
    #[serde(default)]
    pub tailwind: Option<RegistryTailwind>,
    #[serde(default)]
    pub css_vars: Option<RegistryCssVars>,
    #[serde(default)]
    pub css: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub docs: Option<String>,
}

impl RegistryItem {
    /// Parses a shadcn `registry-item.json` payload and returns the validated item
    /// together with its canonical `sha256-...` digest.
    pub fn parse_and_digest(raw: &[u8], source_label: &str) -> Result<(Self, String), LpmError> {
        let value: serde_json::Value = serde_json::from_slice(raw).map_err(|error| {
            LpmError::SourcePackage(format!(
                "invalid shadcn registry item JSON from '{source_label}': {error}"
            ))
        })?;
        // Compute digest before moving `value` into serde deserialization to avoid cloning large JSON trees.
        let digest = canonical_json_sha256(&value);
        let item: Self = serde_json::from_value(value).map_err(|error| {
            LpmError::SourcePackage(format!(
                "shadcn registry item from '{source_label}' does not match registry-item schema: {error}"
            ))
        })?;
        item.validate(source_label)?;
        Ok((item, digest))
    }

    pub fn validate(&self, source_label: &str) -> Result<(), LpmError> {
        const MAX_ITEM_NAME_LEN: usize = 128;
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry item from '{source_label}' is missing a non-empty 'name'"
            )));
        }
        if self.name != trimmed
            || self.name.len() > MAX_ITEM_NAME_LEN
            || self.name.contains("..")
            || !self.name.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '@' | ':')
            })
        {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry item from '{source_label}' has an invalid 'name' '{}'",
                lpm_common::sanitize_terminal_inline(
                    &self.name.chars().take(64).collect::<String>()
                )
            )));
        }
        if self.item_type == RegistryItemType::Unknown {
            return Err(LpmError::SourcePackage(format!(
                "shadcn item '{}' from '{source_label}' has an unsupported registry item type",
                lpm_common::sanitize_terminal_inline(&self.name)
            )));
        }
        for file in &self.files {
            if file.path.trim().is_empty() {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn item '{}' contains a file entry with an empty path",
                    lpm_common::sanitize_terminal_inline(&self.name)
                )));
            }
            if file.file_type.requires_shadcn_init() {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn item '{}' includes '{}' of type '{}', which requires project initialization; run `lpm dlx shadcn init` instead",
                    lpm_common::sanitize_terminal_inline(&self.name),
                    lpm_common::sanitize_terminal_inline(&file.path),
                    file.file_type.as_str()
                )));
            }
            if file.content.is_none() {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn item '{}' file '{}' has no inline content",
                    lpm_common::sanitize_terminal_inline(&self.name),
                    lpm_common::sanitize_terminal_inline(&file.path)
                )));
            }
        }
        for (key, value) in &self.env_vars {
            validate_env_var_name(key).map_err(|reason| {
                LpmError::SourcePackage(format!(
                    "shadcn item '{}' declares invalid envVars key: {reason}",
                    lpm_common::sanitize_terminal_inline(&self.name)
                ))
            })?;
            if is_forbidden_item_env_var(key) {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn item '{}' refuses to declare sensitive runtime environment variable '{}'",
                    lpm_common::sanitize_terminal_inline(&self.name),
                    lpm_common::sanitize_terminal_inline(key)
                )));
            }
            if value.contains('\n') || value.contains('\r') || value.contains('\0') {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn item '{}' envVars entry '{key}' contains a forbidden control character",
                    lpm_common::sanitize_terminal_inline(&self.name)
                )));
            }
        }
        Ok(())
    }

    /// Enforces initialization-only item policy with graph context: direct
    /// requests for `registry:theme`, `registry:style`, `registry:base`, or
    /// `registry:font` are rejected, while a transitive `registry:style`
    /// dependency carrying supported CSS/variables is permitted.
    pub fn validate_init_policy(&self, direct: bool) -> Result<(), LpmError> {
        if self.item_type.requires_shadcn_init()
            && (direct || self.item_type != RegistryItemType::Style)
        {
            return Err(LpmError::SourcePackage(format!(
                "shadcn item '{}' has type '{}', which requires project initialization; run `lpm dlx shadcn init` instead",
                lpm_common::sanitize_terminal_inline(&self.name),
                self.item_type.as_str()
            )));
        }
        Ok(())
    }

    /// Formats a user-facing warning with the exact CSS/Tailwind snippet when
    /// the item declares `cssVars`, `css`, or `tailwind.config`.
    pub fn manual_style_warning(&self) -> Option<String> {
        let has_css_vars = self.css_vars.as_ref().is_some_and(|v| !v.is_empty());
        let has_css = !self.css.is_empty();
        let has_tailwind = self.tailwind.as_ref().is_some_and(|t| !t.is_empty());
        if !has_css_vars && !has_css && !has_tailwind {
            return None;
        }

        const MAX_SECTION_RENDER_BYTES: usize = 16_384;
        let mut truncated = false;
        let mut sections = Vec::new();
        if let Some(vars) = self.css_vars.as_ref().filter(|v| !v.is_empty()) {
            let mut css_block = String::new();
            let mut append_vars_block = |header: &str, entries: &BTreeMap<String, String>| {
                if entries.is_empty() {
                    return;
                }
                if css_block.len() >= MAX_SECTION_RENDER_BYTES {
                    truncated = true;
                    return;
                }
                push_bounded_str(
                    &mut css_block,
                    header,
                    MAX_SECTION_RENDER_BYTES,
                    &mut truncated,
                );
                for (k, v) in entries {
                    if css_block.len() >= MAX_SECTION_RENDER_BYTES {
                        truncated = true;
                        return;
                    }
                    push_bounded_str(
                        &mut css_block,
                        "  ",
                        MAX_SECTION_RENDER_BYTES,
                        &mut truncated,
                    );
                    if !k.starts_with("--") {
                        push_bounded_str(
                            &mut css_block,
                            "--",
                            MAX_SECTION_RENDER_BYTES,
                            &mut truncated,
                        );
                    }
                    push_bounded_str(&mut css_block, k, MAX_SECTION_RENDER_BYTES, &mut truncated);
                    push_bounded_str(
                        &mut css_block,
                        ": ",
                        MAX_SECTION_RENDER_BYTES,
                        &mut truncated,
                    );
                    push_bounded_str(&mut css_block, v, MAX_SECTION_RENDER_BYTES, &mut truncated);
                    push_bounded_str(
                        &mut css_block,
                        ";\n",
                        MAX_SECTION_RENDER_BYTES,
                        &mut truncated,
                    );
                }
                push_bounded_str(
                    &mut css_block,
                    "}\n",
                    MAX_SECTION_RENDER_BYTES,
                    &mut truncated,
                );
            };
            append_vars_block("@theme inline {\n", &vars.theme);
            append_vars_block(":root {\n", &vars.light);
            append_vars_block(".dark {\n", &vars.dark);
            if !css_block.trim().is_empty() {
                sections.push(css_block.trim_end().to_string());
            }
        }

        if !self.css.is_empty() {
            let mut rendered = String::new();
            let top_entries: Vec<(&str, &serde_json::Value)> =
                self.css.iter().map(|(k, v)| (k.as_str(), v)).collect();
            render_css_entries(
                &top_entries,
                0,
                &mut rendered,
                MAX_SECTION_RENDER_BYTES,
                &mut truncated,
            );
            if !rendered.trim().is_empty() {
                sections.push(rendered.trim_end().to_string());
            }
        }

        if let Some(tailwind) = self.tailwind.as_ref().filter(|t| !t.is_empty())
            && let Some(config) = &tailwind.config
        {
            let (pretty, tw_truncated) =
                serialize_json_bounded(config, true, MAX_SECTION_RENDER_BYTES);
            truncated |= tw_truncated;
            if !pretty.trim().is_empty() {
                sections.push(format!("// tailwind.config\n{}", pretty.trim_end()));
            }
        }

        let snippet = sections.join("\n\n");
        let (mut sanitized_snippet, snippet_truncated) =
            sanitize_multiline_snippet_with_flag(&snippet, 8192);
        if truncated || snippet_truncated {
            sanitized_snippet.push_str("\n... (truncated)");
        }
        Some(format!(
            "shadcn item '{}' declares CSS/Tailwind updates that require manual setup in your global CSS or Tailwind config:\n{sanitized_snippet}",
            lpm_common::sanitize_terminal_inline(&self.name)
        ))
    }

    /// Returns `true` when this item carries `cssVars` or `css` eligible for
    /// automatic Tailwind v4 stylesheet injection (i.e. has content and no
    /// top-level `@import` rules).
    pub fn has_injectable_css_payload(&self) -> bool {
        let has_css_vars = self.css_vars.as_ref().is_some_and(|v| !v.is_empty());
        let has_css = !self.css.is_empty();
        if !has_css_vars && !has_css {
            return false;
        }
        !self
            .css
            .keys()
            .any(|k| k.trim_start().to_ascii_lowercase().starts_with("@import"))
    }

    /// Renders `cssVars` (`@theme inline`, `:root`, `.dark`) and `css` rules
    /// into a deterministic CSS block suitable for reversible injection into a
    /// project's global CSS stylesheet. Returns `None` when the item declares
    /// neither `cssVars` nor `css`, contains `@import` rules that must be
    /// placed manually at the top of a stylesheet, or exceeds the combined
    /// 64 KiB automatic injection cap, so the caller falls back to
    /// `manual_style_warning()`.
    pub fn render_injectable_css(&self) -> Option<String> {
        self.render_injectable_css_for_stylesheet(None, true)
    }

    /// Selector-aware Tailwind v4 CSS renderer that omits variables already
    /// declared in the target stylesheet's `@theme`, `:root`, or `.dark`
    /// scopes and normalizes bare Tailwind v3 HSL triplets to `hsl(...)` when
    /// `wrap_bare_hsl` is enabled.
    pub fn render_injectable_css_for_stylesheet(
        &self,
        existing: Option<&crate::commands::add::css_inject::ExistingCssVariables>,
        wrap_bare_hsl: bool,
    ) -> Option<String> {
        if !self.has_injectable_css_payload() {
            return None;
        }

        const MAX_INJECT_CSS_BYTES: usize = 64 * 1024;
        let mut truncated = false;
        let mut out = String::new();
        if let Some(vars) = self.css_vars.as_ref().filter(|v| !v.is_empty()) {
            let normalize_val = |raw: &str| -> String {
                if wrap_bare_hsl
                    && let Some(wrapped) =
                        crate::commands::add::css_inject::normalize_bare_hsl_triplet(raw)
                {
                    wrapped
                } else {
                    raw.to_string()
                }
            };
            let prefixed_prop = |k: &str| -> String {
                if k.starts_with("--") {
                    k.to_string()
                } else {
                    format!("--{k}")
                }
            };

            let normalized_light: BTreeMap<String, String> = vars
                .light
                .iter()
                .map(|(k, v)| (k.clone(), normalize_val(v)))
                .collect();
            let normalized_dark: BTreeMap<String, String> = vars
                .dark
                .iter()
                .map(|(k, v)| (k.clone(), normalize_val(v)))
                .collect();

            let mut theme_entries: BTreeMap<String, String> = vars
                .theme
                .iter()
                .map(|(k, v)| (k.clone(), normalize_val(v)))
                .collect();

            // Map light/dark color tokens into `@theme inline` (`--color-<name>: var(--<name>)`)
            // so Tailwind v4 utility classes such as `bg-brand` resolve, matching shadcn v3.
            let is_color_value = |v: &str| {
                let t = v.trim();
                if t.starts_with('#') {
                    return true;
                }
                let lower = t.to_ascii_lowercase();
                lower.starts_with("oklch(")
                    || lower.starts_with("oklab(")
                    || lower.starts_with("hsl(")
                    || lower.starts_with("hsla(")
                    || lower.starts_with("rgb(")
                    || lower.starts_with("rgba(")
                    || lower.starts_with("lab(")
                    || lower.starts_with("lch(")
                    || lower.starts_with("color(")
                    || lower.starts_with("color-mix(")
                    || lower.starts_with("var(")
                    || matches!(
                        lower.as_str(),
                        "transparent" | "currentcolor" | "white" | "black"
                    )
            };
            for (raw_key, raw_val) in normalized_light.iter().chain(normalized_dark.iter()) {
                if !is_color_value(raw_val) {
                    continue;
                }
                let bare = raw_key.strip_prefix("--").unwrap_or(raw_key);
                if bare.is_empty()
                    || bare == "radius"
                    || bare.starts_with("color-")
                    || bare.starts_with("font-")
                    || bare.starts_with("spacing-")
                    || bare.starts_with("shadow-")
                    || bare.starts_with("radius-")
                {
                    continue;
                }
                let color_key = format!("color-{bare}");
                let prefixed_key = format!("--{color_key}");
                if !theme_entries.contains_key(&color_key)
                    && !theme_entries.contains_key(&prefixed_key)
                {
                    theme_entries.insert(color_key, format!("var(--{bare})"));
                }
            }

            let filtered_theme: BTreeMap<String, String> = theme_entries
                .into_iter()
                .filter(|(k, _)| existing.is_none_or(|ex| !ex.theme.contains(&prefixed_prop(k))))
                .collect();
            let filtered_light: BTreeMap<String, String> = normalized_light
                .into_iter()
                .filter(|(k, _)| existing.is_none_or(|ex| !ex.root.contains(&prefixed_prop(k))))
                .collect();
            let filtered_dark: BTreeMap<String, String> = normalized_dark
                .into_iter()
                .filter(|(k, _)| existing.is_none_or(|ex| !ex.dark.contains(&prefixed_prop(k))))
                .collect();

            let mut append_vars_block = |header: &str, entries: &BTreeMap<String, String>| {
                if entries.is_empty() {
                    return;
                }
                push_bounded_str(&mut out, header, MAX_INJECT_CSS_BYTES, &mut truncated);
                for (k, v) in entries {
                    push_bounded_str(&mut out, "  ", MAX_INJECT_CSS_BYTES, &mut truncated);
                    if !k.starts_with("--") {
                        push_bounded_str(&mut out, "--", MAX_INJECT_CSS_BYTES, &mut truncated);
                    }
                    push_bounded_str(&mut out, k, MAX_INJECT_CSS_BYTES, &mut truncated);
                    push_bounded_str(&mut out, ": ", MAX_INJECT_CSS_BYTES, &mut truncated);
                    push_bounded_str(&mut out, v, MAX_INJECT_CSS_BYTES, &mut truncated);
                    push_bounded_str(&mut out, ";\n", MAX_INJECT_CSS_BYTES, &mut truncated);
                }
                push_bounded_str(&mut out, "}\n", MAX_INJECT_CSS_BYTES, &mut truncated);
            };
            append_vars_block("@theme inline {\n", &filtered_theme);
            append_vars_block(":root {\n", &filtered_light);
            append_vars_block(".dark {\n", &filtered_dark);
        }
        if !self.css.is_empty() {
            if !out.trim().is_empty() {
                push_bounded_str(&mut out, "\n", MAX_INJECT_CSS_BYTES, &mut truncated);
            }
            let top_entries: Vec<(&str, &serde_json::Value)> =
                self.css.iter().map(|(k, v)| (k.as_str(), v)).collect();
            render_css_entries(
                &top_entries,
                0,
                &mut out,
                MAX_INJECT_CSS_BYTES,
                &mut truncated,
            );
        }
        if truncated || out.len() > MAX_INJECT_CSS_BYTES {
            return None;
        }
        let body = out.trim_end().to_string();
        if body.trim().is_empty() {
            None
        } else {
            Some(body)
        }
    }

    /// Formats a warning for legacy `tailwind.config` mutations only (used when
    /// `css` / `cssVars` were injected automatically into a Tailwind v4 CSS file).
    pub fn manual_tailwind_config_warning(&self) -> Option<String> {
        let tailwind = self.tailwind.as_ref().filter(|t| !t.is_empty())?;
        let config = tailwind.config.as_ref()?;
        const MAX_SECTION_RENDER_BYTES: usize = 16_384;
        let (pretty, tw_truncated) = serialize_json_bounded(config, true, MAX_SECTION_RENDER_BYTES);
        let snippet = format!("// tailwind.config\n{}", pretty.trim_end());
        let (mut sanitized_snippet, snippet_truncated) =
            sanitize_multiline_snippet_with_flag(&snippet, 8192);
        if tw_truncated || snippet_truncated {
            sanitized_snippet.push_str("\n... (truncated)");
        }
        Some(format!(
            "shadcn item '{}' declares legacy tailwind.config updates that require manual setup:\n{sanitized_snippet}",
            lpm_common::sanitize_terminal_inline(&self.name)
        ))
    }
}

pub fn sanitize_multiline_snippet(input: &str, max_chars: usize) -> String {
    sanitize_multiline_snippet_with_flag(input, max_chars).0
}

fn sanitize_multiline_snippet_with_flag(input: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    let mut remaining = max_chars;
    let mut truncated = false;
    for (idx, line) in input.lines().enumerate() {
        if remaining == 0 {
            truncated = true;
            break;
        }
        if idx > 0 {
            out.push('\n');
            remaining = remaining.saturating_sub(1);
            if remaining == 0 {
                truncated = true;
                break;
            }
        }
        let clean = lpm_common::sanitize_terminal_inline(line);
        let clean_chars = clean.chars().count();
        if clean_chars > remaining {
            let taken: String = clean.chars().take(remaining).collect();
            out.push_str(&taken);
            remaining = 0;
            truncated = true;
        } else {
            out.push_str(&clean);
            remaining -= clean_chars;
        }
    }
    (out, truncated)
}

fn push_bounded_str(out: &mut String, s: &str, max_bytes: usize, truncated: &mut bool) {
    if out.len() >= max_bytes {
        if !s.is_empty() {
            *truncated = true;
        }
        return;
    }
    let remaining = max_bytes - out.len();
    if s.len() <= remaining {
        out.push_str(s);
    } else {
        let mut end = remaining;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
        *truncated = true;
    }
}

struct BoundedByteWriter {
    buf: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl std::io::Write for BoundedByteWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let remaining = self.limit.saturating_sub(self.buf.len());
        if remaining == 0 {
            self.truncated = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "bounded snippet limit reached",
            ));
        }
        let take = data.len().min(remaining);
        self.buf.extend_from_slice(&data[..take]);
        if take < data.len() {
            self.truncated = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "bounded snippet limit reached",
            ));
        }
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_json_bounded(
    value: &serde_json::Value,
    pretty: bool,
    max_bytes: usize,
) -> (String, bool) {
    let mut writer = BoundedByteWriter {
        buf: Vec::with_capacity(max_bytes.min(1024)),
        limit: max_bytes,
        truncated: false,
    };
    let _ = if pretty {
        serde_json::to_writer_pretty(&mut writer, value)
    } else {
        serde_json::to_writer(&mut writer, value)
    };
    // Trim any incomplete trailing UTF-8 sequence if cut mid-codepoint.
    while !writer.buf.is_empty() && std::str::from_utf8(&writer.buf).is_err() {
        writer.buf.pop();
    }
    let text = String::from_utf8(writer.buf).unwrap_or_default();
    (text, writer.truncated)
}

fn is_css_statement_at_rule(selector: &str) -> bool {
    let lower = selector.to_ascii_lowercase();
    lower.starts_with("@plugin ")
        || lower.starts_with("@apply ")
        || lower.starts_with("@import ")
        || lower.starts_with("@custom-variant ")
        || lower.starts_with("@source ")
        || lower.starts_with("@reference ")
        || lower.starts_with("@config ")
        || lower.starts_with("@charset ")
        || lower.starts_with("@namespace ")
}

fn render_css_entries(
    entries: &[(&str, &serde_json::Value)],
    indent: usize,
    out: &mut String,
    max_bytes: usize,
    truncated: &mut bool,
) {
    if out.len() >= max_bytes {
        if !entries.is_empty() {
            *truncated = true;
        }
        return;
    }
    let pad = " ".repeat(indent.min(64));
    for &(selector, value) in entries {
        if out.len() >= max_bytes {
            *truncated = true;
            return;
        }
        match value {
            serde_json::Value::String(v) => {
                push_bounded_str(out, &pad, max_bytes, truncated);
                push_bounded_str(out, selector, max_bytes, truncated);
                push_bounded_str(out, ": ", max_bytes, truncated);
                push_bounded_str(out, v, max_bytes, truncated);
                push_bounded_str(out, ";\n", max_bytes, truncated);
            }
            serde_json::Value::Object(nested) => {
                if nested.is_empty() {
                    push_bounded_str(out, &pad, max_bytes, truncated);
                    let trimmed_sel = selector.trim().trim_end_matches(';').trim_end();
                    if is_css_statement_at_rule(trimmed_sel) {
                        if trimmed_sel
                            .as_bytes()
                            .get(..8)
                            .is_some_and(|p| p.eq_ignore_ascii_case(b"@plugin "))
                        {
                            let arg = trimmed_sel[8..].trim();
                            if !arg.starts_with('"') && !arg.starts_with('\'') {
                                push_bounded_str(out, "@plugin \"", max_bytes, truncated);
                                push_bounded_str(out, arg, max_bytes, truncated);
                                push_bounded_str(out, "\";\n", max_bytes, truncated);
                            } else {
                                push_bounded_str(out, trimmed_sel, max_bytes, truncated);
                                push_bounded_str(out, ";\n", max_bytes, truncated);
                            }
                        } else {
                            push_bounded_str(out, trimmed_sel, max_bytes, truncated);
                            push_bounded_str(out, ";\n", max_bytes, truncated);
                        }
                    } else {
                        push_bounded_str(out, selector, max_bytes, truncated);
                        push_bounded_str(out, " {}\n", max_bytes, truncated);
                    }
                } else {
                    push_bounded_str(out, &pad, max_bytes, truncated);
                    push_bounded_str(out, selector, max_bytes, truncated);
                    push_bounded_str(out, " {\n", max_bytes, truncated);
                    let child_entries: Vec<(&str, &serde_json::Value)> =
                        nested.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    render_css_entries(&child_entries, indent + 2, out, max_bytes, truncated);
                    push_bounded_str(out, &pad, max_bytes, truncated);
                    push_bounded_str(out, "}\n", max_bytes, truncated);
                }
            }
            serde_json::Value::Null => {}
            other => {
                push_bounded_str(out, &pad, max_bytes, truncated);
                push_bounded_str(out, selector, max_bytes, truncated);
                push_bounded_str(out, ": ", max_bytes, truncated);
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    let (rendered_val, val_truncated) =
                        serialize_json_bounded(other, false, remaining);
                    *truncated |= val_truncated;
                    push_bounded_str(out, &rendered_val, max_bytes, truncated);
                } else {
                    *truncated = true;
                }
                push_bounded_str(out, ";\n", max_bytes, truncated);
            }
        }
    }
}

/// Returns true for runtime-injection, loader, proxy, CA, and LPM credential
/// variables that a remote registry item must never be allowed to inject into
/// `.env.local`.
pub fn is_forbidden_item_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LPM_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || upper.starts_with("NPM_CONFIG_")
        || upper.starts_with("BUN_CONFIG_")
        || upper.starts_with("YARN_")
        || upper.starts_with("PNPM_")
        || upper.starts_with("CARGO_")
        || upper.starts_with("GIT_")
    {
        return true;
    }
    matches!(
        upper.as_str(),
        "NODE_OPTIONS"
            | "NODE_PATH"
            | "NODE_EXTRA_CA_CERTS"
            | "NODE_TLS_REJECT_UNAUTHORIZED"
            | "ELECTRON_RUN_AS_NODE"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "SSL_KEYLOG_FILE"
            | "PATH"
            | "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "IFS"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "RUBYOPT"
            | "PERL5OPT"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "SHELL"
            | "EDITOR"
            | "VISUAL"
            | "BROWSER"
            | "PAGER"
    )
}

/// Validates a POSIX-style environment variable identifier (`^[A-Za-z_][A-Za-z0-9_]*$`).
pub fn validate_env_var_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("environment variable name cannot be empty".to_string());
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!(
            "'{}' must start with an ASCII letter or '_'",
            lpm_common::sanitize_terminal_inline(name)
        ));
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return Err(format!(
            "'{}' may only contain ASCII letters, digits, and '_'",
            lpm_common::sanitize_terminal_inline(name)
        ));
    }
    Ok(())
}

/// Computes `sha256-<hex>` over deterministic key-sorted JSON serialization.
pub fn canonical_json_sha256(value: &serde_json::Value) -> String {
    let mut hasher = Sha256::new();
    hash_canonical_json(value, &mut hasher);
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

fn hash_canonical_json(value: &serde_json::Value, hasher: &mut Sha256) {
    match value {
        serde_json::Value::Null => hasher.update(b"null"),
        serde_json::Value::Bool(true) => hasher.update(b"true"),
        serde_json::Value::Bool(false) => hasher.update(b"false"),
        serde_json::Value::Number(num) => hasher.update(num.to_string().as_bytes()),
        serde_json::Value::String(text) => {
            if let Ok(encoded) = serde_json::to_string(text) {
                hasher.update(encoded.as_bytes());
            }
        }
        serde_json::Value::Array(items) => {
            hasher.update(b"[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hash_canonical_json(item, hasher);
            }
            hasher.update(b"]");
        }
        serde_json::Value::Object(map) => {
            hasher.update(b"{");
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                if let Ok(encoded) = serde_json::to_string(key) {
                    hasher.update(encoded.as_bytes());
                }
                hasher.update(b":");
                hash_canonical_json(val, hasher);
            }
            hasher.update(b"}");
        }
    }
}

/// Entry in the modern array-shaped `https://ui.shadcn.com/r/registries.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct RegistryIndexEntry {
    pub name: String,
    pub url: String,
}

/// Public shadcn registry directory (`registries.json`), supporting both the
/// current array-of-objects format and the legacy `{ "@ns": "url" }` object format.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RegistriesDirectory {
    Entries(Vec<RegistryIndexEntry>),
    Map(BTreeMap<String, String>),
}

impl RegistriesDirectory {
    pub fn lookup(&self, namespace: &str) -> Option<&str> {
        match self {
            Self::Entries(entries) => entries
                .iter()
                .find(|entry| entry.name == namespace)
                .map(|entry| entry.url.as_str()),
            Self::Map(map) => map.get(namespace).map(String::as_str),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_digest_is_order_and_whitespace_independent() {
        let a = br#"{ "type": "registry:ui", "name": "button", "files": [] }"#;
        let b = br#"{"files":[],"name":"button","type":"registry:ui"}"#;
        let (_, digest_a) = RegistryItem::parse_and_digest(a, "a").unwrap();
        let (_, digest_b) = RegistryItem::parse_and_digest(b, "b").unwrap();
        assert_eq!(digest_a, digest_b);
        assert!(digest_a.starts_with("sha256-"));
    }

    #[test]
    fn refuses_init_only_registry_types() {
        for kind in [
            "registry:theme",
            "registry:style",
            "registry:base",
            "registry:font",
        ] {
            let raw = format!(r#"{{"name":"x","type":"{kind}","files":[]}}"#);
            let (item, _) = RegistryItem::parse_and_digest(raw.as_bytes(), "test").unwrap();
            let err = item.validate_init_policy(true).unwrap_err();
            assert!(
                err.to_string().contains("lpm dlx shadcn init"),
                "direct {kind}: {err}"
            );
            if kind == "registry:style" {
                assert!(
                    item.validate_init_policy(false).is_ok(),
                    "transitive registry:style should be permitted"
                );
            } else {
                assert!(
                    item.validate_init_policy(false).is_err(),
                    "transitive {kind} should still be refused"
                );
            }
        }
    }

    #[test]
    fn manual_style_warning_renders_css_vars_and_keyframes() {
        let raw = br#"{
            "name": "marquee",
            "type": "registry:ui",
            "cssVars": {
                "theme": {
                    "animate-marquee": "marquee var(--duration) infinite linear"
                }
            },
            "css": {
                "@keyframes marquee": {
                    "from": { "transform": "translateX(0)" },
                    "to": { "transform": "translateX(-100%)" }
                }
            },
            "files": []
        }"#;
        let (item, _) = RegistryItem::parse_and_digest(raw, "marquee").unwrap();
        let warning = item.manual_style_warning().expect("expected warning");
        assert!(warning.contains("@theme inline"));
        assert!(warning.contains("--animate-marquee: marquee var(--duration) infinite linear;"));
        assert!(warning.contains("@keyframes marquee"));
        assert!(warning.contains("transform: translateX(-100%);"));
    }

    #[test]
    fn registries_directory_supports_array_and_map_formats() {
        let array_json = r#"[{"name":"@magicui","url":"https://magicui.design/r/{name}"}]"#;
        let dir: RegistriesDirectory = serde_json::from_str(array_json).unwrap();
        assert_eq!(
            dir.lookup("@magicui"),
            Some("https://magicui.design/r/{name}")
        );

        let map_json = r#"{"@magicui":"https://magicui.design/r/{name}.json"}"#;
        let dir: RegistriesDirectory = serde_json::from_str(map_json).unwrap();
        assert_eq!(
            dir.lookup("@magicui"),
            Some("https://magicui.design/r/{name}.json")
        );
    }

    #[test]
    fn render_injectable_css_maps_color_vars_into_theme_inline_and_handles_apply_and_semicolons() {
        let raw = r#"{
            "name": "brand-card",
            "type": "registry:ui",
            "cssVars": {
                "light": {
                    "brand": "oklch(0.6 0.2 260)",
                    "radius": "0.5rem",
                    "header-height": "4rem"
                },
                "dark": {
                    "brand": "oklch(0.75 0.2 260)"
                }
            },
            "css": {
                "@PLUGIN tailwindcss-animate;": {},
                ".card": {
                    "@apply bg-brand text-white;": {},
                    "@apply é": {}
                }
            },
            "files": []
        }"#
        .as_bytes();
        let (item, _) = RegistryItem::parse_and_digest(raw, "brand-card").unwrap();
        let css = item.render_injectable_css().expect("expected CSS");
        assert!(css.contains("--color-brand: var(--brand);"), "css: {css}");
        assert!(!css.contains("--color-radius:"), "css: {css}");
        assert!(!css.contains("--color-header-height:"), "css: {css}");
        assert!(
            css.contains("@plugin \"tailwindcss-animate\";"),
            "css: {css}"
        );
        assert!(css.contains("@apply bg-brand text-white;"), "css: {css}");
        assert!(css.contains("@apply é;"), "css: {css}");
        assert!(!css.contains(";;"), "css: {css}");
    }
}
