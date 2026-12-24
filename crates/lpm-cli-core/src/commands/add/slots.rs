//! Multi-slot destination resolution, shadcn `components.json` parsing, and
//! `tsconfig.json` / `jsconfig.json` `extends`-aware alias resolution.

#![allow(dead_code)]

use lpm_cli_config::project_config::AddPathsProjectConfig;
use lpm_common::LpmError;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 16;

/// Named destination slots shared by `lpm.config.json` and shadcn registry items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DestinationSlot {
    Ui,
    Components,
    Hooks,
    Lib,
    Utils,
    Styles,
    Root,
}

impl DestinationSlot {
    pub const ALL: [Self; 7] = [
        Self::Ui,
        Self::Components,
        Self::Hooks,
        Self::Lib,
        Self::Utils,
        Self::Styles,
        Self::Root,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ui => "ui",
            Self::Components => "components",
            Self::Hooks => "hooks",
            Self::Lib => "lib",
            Self::Utils => "utils",
            Self::Styles => "styles",
            Self::Root => "root",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ui" => Some(Self::Ui),
            "components" => Some(Self::Components),
            "hooks" => Some(Self::Hooks),
            "lib" => Some(Self::Lib),
            "utils" => Some(Self::Utils),
            "styles" => Some(Self::Styles),
            "root" => Some(Self::Root),
            _ => None,
        }
    }
}

/// Parsed subset of shadcn's `components.json` (aligned with
/// `https://ui.shadcn.com/schema.json`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsJson {
    #[serde(default)]
    pub style: Option<String>,
    #[serde(default)]
    pub rsc: Option<bool>,
    #[serde(default)]
    pub tsx: Option<bool>,
    #[serde(default)]
    pub icon_library: Option<String>,
    #[serde(default)]
    pub rtl: Option<bool>,
    #[serde(default)]
    pub tailwind: Option<ComponentsTailwind>,
    #[serde(default)]
    pub aliases: ComponentsAliases,
    #[serde(default)]
    pub registries: BTreeMap<String, ComponentsRegistryEntry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsTailwind {
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub css: Option<String>,
    #[serde(default)]
    pub base_color: Option<String>,
    #[serde(default)]
    pub css_variables: Option<bool>,
    #[serde(default)]
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsAliases {
    #[serde(default)]
    pub components: Option<String>,
    #[serde(default)]
    pub utils: Option<String>,
    #[serde(default)]
    pub ui: Option<String>,
    #[serde(default)]
    pub lib: Option<String>,
    #[serde(default)]
    pub hooks: Option<String>,
}

impl ComponentsAliases {
    pub fn alias_for_slot(&self, slot: DestinationSlot) -> Option<&str> {
        match slot {
            DestinationSlot::Ui => self.ui.as_deref(),
            DestinationSlot::Components => self.components.as_deref(),
            DestinationSlot::Hooks => self.hooks.as_deref(),
            DestinationSlot::Lib => self.lib.as_deref(),
            DestinationSlot::Utils => self.utils.as_deref(),
            DestinationSlot::Styles | DestinationSlot::Root => None,
        }
    }
}

/// A registry namespace entry in `components.json > registries`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ComponentsRegistryEntry {
    Url(String),
    Config(ComponentsRegistryConfig),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsRegistryConfig {
    pub url: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl ComponentsRegistryEntry {
    pub fn url(&self) -> &str {
        match self {
            Self::Url(url) => url,
            Self::Config(config) => &config.url,
        }
    }
}

/// Reads and parses `<project_dir>/components.json` if present.
///
/// Returns `Ok(None)` when `components.json` does not exist.
pub fn load_components_json(project_dir: &Path) -> Result<Option<ComponentsJson>, LpmError> {
    let path = project_dir.join("components.json");
    let raw = match lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => {
            return Err(LpmError::ProjectFile(format!(
                "failed to read {}: {error}",
                path.display()
            )));
        }
    };
    let cleaned = strip_jsonc(&raw);
    let parsed: ComponentsJson = serde_json::from_str(&cleaned).map_err(|error| {
        LpmError::ProjectFile(format!("failed to parse {}: {error}", path.display()))
    })?;
    Ok(Some(parsed))
}

/// Merged `compilerOptions.paths` and `baseUrl` loaded from `tsconfig.json` or
/// `jsconfig.json`, following `extends` chains.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedTsconfigPaths {
    pub(crate) base_url: Option<String>,
    pub(crate) paths: Vec<(String, Vec<String>)>,
}

/// Loads `compilerOptions.paths` and `baseUrl` from `tsconfig.json` or
/// `jsconfig.json` in `project_dir`, following `extends` recursively.
pub(crate) fn load_tsconfig_paths(project_dir: &Path) -> Option<ResolvedTsconfigPaths> {
    for config_name in ["tsconfig.json", "jsconfig.json"] {
        let config_path = project_dir.join(config_name);
        let mut visited = HashSet::new();
        if let Some(resolved) = load_tsconfig_file(project_dir, &config_path, 0, &mut visited)
            && !resolved.paths.is_empty()
        {
            return Some(resolved);
        }
    }
    None
}

fn load_tsconfig_file(
    project_dir: &Path,
    config_path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
) -> Option<ResolvedTsconfigPaths> {
    if depth >= MAX_TSCONFIG_EXTENDS_DEPTH {
        return None;
    }
    let canonical = config_path.canonicalize().ok()?;
    if !visited.insert(canonical.clone()) {
        return None;
    }

    let content =
        lpm_common::read_text_file_capped(&canonical, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let cleaned = strip_jsonc(&content);
    let doc: serde_json::Value = serde_json::from_str(&cleaned).ok()?;
    let config_dir = canonical.parent().unwrap_or(project_dir);

    let mut merged = ResolvedTsconfigPaths::default();
    let mut path_positions: BTreeMap<String, usize> = BTreeMap::new();

    // Merge `extends` first so child entries override parent entries.
    if let Some(extends) = doc.get("extends") {
        let parents: Vec<&str> = match extends {
            serde_json::Value::String(s) => vec![s.as_str()],
            serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        };
        for parent_spec in parents {
            if let Some(parent_path) = resolve_extends_path(project_dir, config_dir, parent_spec)
                && let Some(parent_resolved) =
                    load_tsconfig_file(project_dir, &parent_path, depth + 1, visited)
            {
                if parent_resolved.base_url.is_some() {
                    merged.base_url = parent_resolved.base_url;
                }
                for (key, targets) in parent_resolved.paths {
                    upsert_path(&mut merged.paths, &mut path_positions, key, targets);
                }
            }
        }
    }

    if let Some(compiler_options) = doc.get("compilerOptions").and_then(|v| v.as_object()) {
        let local_base_url = compiler_options
            .get("baseUrl")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if let Some(ref base) = local_base_url {
            merged.base_url = Some(rebase_to_project(project_dir, config_dir, base));
        }

        if let Some(paths_obj) = compiler_options.get("paths").and_then(|v| v.as_object()) {
            let effective_base_dir = local_base_url
                .as_deref()
                .map_or_else(|| config_dir.to_path_buf(), |b| config_dir.join(b));
            for (key, value) in paths_obj {
                let Some(arr) = value.as_array() else {
                    continue;
                };
                let targets: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|target| {
                        let expanded = target.replace("${configDir}", ".");
                        rebase_target_pattern(project_dir, &effective_base_dir, &expanded)
                    })
                    .collect();
                if !targets.is_empty() {
                    upsert_path(&mut merged.paths, &mut path_positions, key.clone(), targets);
                }
            }
        }
    }

    Some(merged)
}

fn upsert_path(
    paths: &mut Vec<(String, Vec<String>)>,
    positions: &mut BTreeMap<String, usize>,
    key: String,
    targets: Vec<String>,
) {
    if let Some(&idx) = positions.get(&key) {
        paths[idx].1 = targets;
    } else {
        positions.insert(key.clone(), paths.len());
        paths.push((key, targets));
    }
}

fn resolve_extends_path(project_dir: &Path, config_dir: &Path, spec: &str) -> Option<PathBuf> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let candidate = if spec.starts_with("./") || spec.starts_with("../") || spec == "." {
        config_dir.join(spec)
    } else {
        project_dir.join("node_modules").join(spec)
    };
    if candidate.is_file() {
        return Some(candidate);
    }
    if candidate.extension().is_none() {
        let with_json = candidate.with_extension("json");
        if with_json.is_file() {
            return Some(with_json);
        }
    }
    let tsconfig_inside = candidate.join("tsconfig.json");
    if tsconfig_inside.is_file() {
        return Some(tsconfig_inside);
    }
    None
}

fn rebase_to_project(project_dir: &Path, canonical_config_dir: &Path, relative: &str) -> String {
    let project_canonical = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    let joined = canonical_config_dir.join(relative);
    if let Some(rel) = pathdiff::diff_paths(&joined, &project_canonical) {
        let rendered = rel.to_string_lossy().replace('\\', "/");
        if rendered.is_empty() {
            ".".to_string()
        } else {
            rendered
        }
    } else {
        relative.to_string()
    }
}

fn rebase_target_pattern(project_dir: &Path, canonical_base_dir: &Path, pattern: &str) -> String {
    let project_canonical = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    if canonical_base_dir == project_canonical {
        return pattern.to_string();
    }
    let Some(rel_base) = pathdiff::diff_paths(canonical_base_dir, &project_canonical) else {
        return pattern.to_string();
    };
    let clean_pattern = pattern.strip_prefix("./").unwrap_or(pattern);
    if clean_pattern.is_empty() || clean_pattern == "." {
        let rendered = rel_base.to_string_lossy().replace('\\', "/");
        return if rendered.is_empty() {
            ".".to_string()
        } else if rendered.starts_with("./") || rendered.starts_with("../") {
            rendered
        } else {
            format!("./{rendered}")
        };
    }
    let combined = rel_base.join(clean_pattern);
    let rendered = combined.to_string_lossy().replace('\\', "/");
    if rendered.starts_with("./") || rendered.starts_with("../") {
        rendered
    } else {
        format!("./{rendered}")
    }
}

/// Resolves an import alias (such as `"@/components/ui"` or `"~/lib"`) to a
/// project-relative filesystem path using `tsconfig.json` / `jsconfig.json`
/// `paths`, falling back to conventional `@/` / `~/` mapping when no tsconfig
/// mapping matches.
///
/// Returns `None` if the resolved path would escape `project_dir` or is empty.
pub(crate) fn resolve_alias_to_project_path(
    project_dir: &Path,
    alias: &str,
    tsconfig: Option<&ResolvedTsconfigPaths>,
) -> Option<PathBuf> {
    let alias = alias.trim().trim_end_matches('/');
    if alias.is_empty() {
        return None;
    }

    if let Some(tsconfig) = tsconfig
        && let Some(resolved) = match_tsconfig_alias(alias, tsconfig)
    {
        return sanitize_project_relative(resolved);
    }

    // Fallback for projects without matching `tsconfig.json` paths.
    if let Some(rest) = alias
        .strip_prefix("@/")
        .or_else(|| alias.strip_prefix("~/"))
    {
        let base = if project_dir.join("src").is_dir() && !rest.starts_with("src/") {
            PathBuf::from("src").join(rest)
        } else {
            PathBuf::from(rest)
        };
        return sanitize_project_relative(base);
    }

    // Plain relative path like `./src/components` or `src/components`.
    if !alias.starts_with('@') && !alias.starts_with('#') && !alias.starts_with('~') {
        return sanitize_project_relative(PathBuf::from(alias));
    }

    None
}

fn match_tsconfig_alias(alias: &str, tsconfig: &ResolvedTsconfigPaths) -> Option<PathBuf> {
    // Prefer exact match first, then longest wildcard prefix match.
    let mut best_wildcard: Option<(usize, PathBuf)> = None;

    for (pattern, targets) in &tsconfig.paths {
        let Some(first_target) = targets.first() else {
            continue;
        };
        if !pattern.contains('*') {
            if pattern == alias {
                return normalize_relative_path(first_target);
            }
            continue;
        }
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if suffix.contains('*') {
            continue;
        }
        if let Some(after_prefix) = alias.strip_prefix(prefix)
            && let Some(matched) = after_prefix.strip_suffix(suffix)
        {
            let replaced = first_target.replacen('*', matched, 1);
            if let Some(norm) = normalize_relative_path(&replaced) {
                let score = prefix.len() + suffix.len();
                if best_wildcard
                    .as_ref()
                    .is_none_or(|(best_score, _)| score > *best_score)
                {
                    best_wildcard = Some((score, norm));
                }
            }
        }
    }

    best_wildcard.map(|(_, path)| path)
}

fn normalize_relative_path(raw: &str) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

fn sanitize_project_relative(path: PathBuf) -> Option<PathBuf> {
    let normalized = normalize_relative_path(&path.to_string_lossy().replace('\\', "/"))?;
    if normalized.as_os_str().is_empty() {
        return None;
    }
    if normalized.components().any(|c| {
        matches!(c, Component::Normal(name) if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(".lpm") || lpm_common::names::is_git_dir_name(s)))
    }) {
        return None;
    }
    Some(normalized)
}

/// Resolves the project-relative directory for a [`DestinationSlot`].
///
/// Precedence:
/// 1. `lpm.toml` `[add.paths].<slot>`
/// 2. `components.json` `aliases.<slot>` (or `tailwind.css` parent for `Styles`)
///    resolved via `tsconfig.json` / `jsconfig.json`
/// 3. Framework defaults (`src/` vs root layout)
/// 4. `fallback_target_dir` (or project root for `Root`)
pub fn resolve_slot_dir(
    project_dir: &Path,
    slot: DestinationSlot,
    lpm_toml_paths: Option<&AddPathsProjectConfig>,
    components_json: Option<&ComponentsJson>,
    framework: &str,
    fallback_target_dir: &Path,
) -> PathBuf {
    let tsconfig = load_tsconfig_paths(project_dir);
    resolve_slot_dir_with_tsconfig(
        project_dir,
        slot,
        lpm_toml_paths,
        components_json,
        tsconfig.as_ref(),
        framework,
        fallback_target_dir,
    )
}

pub(crate) fn resolve_slot_dir_with_tsconfig(
    project_dir: &Path,
    slot: DestinationSlot,
    lpm_toml_paths: Option<&AddPathsProjectConfig>,
    components_json: Option<&ComponentsJson>,
    tsconfig: Option<&ResolvedTsconfigPaths>,
    framework: &str,
    fallback_target_dir: &Path,
) -> PathBuf {
    // 1. Explicit `lpm.toml` `[add.paths]` override.
    if let Some(configured) = lpm_toml_paths.and_then(|paths| paths.get(slot.as_str())) {
        let trimmed = configured.trim();
        if trimmed == "." {
            return project_dir.to_path_buf();
        }
        return project_dir.join(trimmed);
    }

    if slot == DestinationSlot::Root {
        return project_dir.to_path_buf();
    }

    // 2. `components.json` aliases / `tailwind.css`.
    if let Some(cj) = components_json {
        if slot == DestinationSlot::Styles {
            if let Some(css_file) = cj.tailwind.as_ref().and_then(|t| t.css.as_deref()) {
                let css_path = Path::new(css_file);
                if let Some(parent) = css_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .and_then(|p| sanitize_project_relative(p.to_path_buf()))
                {
                    return project_dir.join(parent);
                }
            }
        } else if let Some(alias) = cj.aliases.alias_for_slot(slot) {
            if let Some(resolved) = resolve_alias_to_project_path(project_dir, alias, tsconfig) {
                // `aliases.utils` conventionally points to a file (`@/lib/utils`)
                // rather than a directory; when `aliases.lib` is also present or
                // the path ends with `utils` and isn't an existing directory,
                // map `DestinationSlot::Utils` to its parent directory.
                if slot == DestinationSlot::Utils
                    && resolved.file_name().and_then(|n| n.to_str()) == Some("utils")
                    && !project_dir.join(&resolved).is_dir()
                    && let Some(parent) = resolved.parent().filter(|p| !p.as_os_str().is_empty())
                {
                    return project_dir.join(parent);
                }
                return project_dir.join(resolved);
            }
        } else if slot == DestinationSlot::Ui
            && let Some(components_alias) = cj.aliases.components.as_deref()
            && let Some(resolved) =
                resolve_alias_to_project_path(project_dir, components_alias, tsconfig)
        {
            return project_dir.join(resolved).join("ui");
        }
    }

    // 3. Framework defaults.
    if let Some(default_rel) = default_slot_relative_dir(project_dir, slot, framework) {
        return project_dir.join(default_rel);
    }

    // 4. Fallback.
    fallback_target_dir.to_path_buf()
}

fn default_slot_relative_dir(
    project_dir: &Path,
    slot: DestinationSlot,
    framework: &str,
) -> Option<PathBuf> {
    let base_prefix = match framework {
        "next-app" => {
            if project_dir.join("src").is_dir() && !project_dir.join("components").is_dir() {
                "src"
            } else {
                ""
            }
        }
        "react-router" => {
            if project_dir.join("app").is_dir() {
                "app"
            } else {
                "src"
            }
        }
        "next-pages" | "vite" | "remix" | "tanstack-start" | "astro" => "src",
        _ => {
            if project_dir.join("src").is_dir() {
                "src"
            } else {
                ""
            }
        }
    };

    let sub = match slot {
        DestinationSlot::Ui => "components/ui",
        DestinationSlot::Components => "components",
        DestinationSlot::Hooks => "hooks",
        DestinationSlot::Lib | DestinationSlot::Utils => "lib",
        DestinationSlot::Styles => "styles",
        DestinationSlot::Root => return None,
    };

    Some(if base_prefix.is_empty() {
        PathBuf::from(sub)
    } else {
        PathBuf::from(base_prefix).join(sub)
    })
}

/// Builds `(author_prefix, buyer_prefix)` rewrite rules from `components.json`
/// aliases for multi-prefix import rewriting (longest prefix first).
pub fn build_shadcn_alias_rewrites(components_json: &ComponentsJson) -> Vec<(String, String)> {
    let mut rules: Vec<(String, String)> = Vec::new();
    let aliases = &components_json.aliases;

    let components_prefix = aliases
        .components
        .as_deref()
        .map_or_else(|| "@/components/".to_string(), normalize_dir_alias);
    let ui_prefix = aliases
        .ui
        .as_deref()
        .map_or_else(|| format!("{components_prefix}ui/"), normalize_dir_alias);
    let lib_prefix = aliases
        .lib
        .as_deref()
        .map_or_else(|| "@/lib/".to_string(), normalize_dir_alias);
    let hooks_prefix = aliases
        .hooks
        .as_deref()
        .map_or_else(|| "@/hooks/".to_string(), normalize_dir_alias);

    // Registry target placeholders (`@ui/`, `@components/`, `@lib/`, `@hooks/`).
    rules.push(("@ui/".to_string(), ui_prefix.clone()));
    rules.push(("@components/".to_string(), components_prefix.clone()));
    rules.push(("@lib/".to_string(), lib_prefix.clone()));
    rules.push(("@hooks/".to_string(), hooks_prefix.clone()));

    // Standard shadcn author prefixes (`@/components/ui/`, `@/components/`,
    // `@/lib/utils`, `@/lib/`, `@/hooks/`).
    if let Some(utils_alias) = aliases.utils.as_deref() {
        let utils_clean = utils_alias.trim().trim_end_matches('/');
        if !utils_clean.is_empty() && utils_clean != "@/lib/utils" {
            rules.push(("@/lib/utils".to_string(), utils_clean.to_string()));
        }
    }
    if ui_prefix != "@/components/ui/" {
        rules.push(("@/components/ui/".to_string(), ui_prefix));
    }
    if components_prefix != "@/components/" {
        rules.push(("@/components/".to_string(), components_prefix));
    }
    if lib_prefix != "@/lib/" {
        rules.push(("@/lib/".to_string(), lib_prefix));
    }
    if hooks_prefix != "@/hooks/" {
        rules.push(("@/hooks/".to_string(), hooks_prefix));
    }

    // Longest author prefix first so `@/components/ui/` wins over `@/components/`.
    rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    rules.dedup_by(|a, b| a.0 == b.0);
    rules
}

fn normalize_dir_alias(alias: &str) -> String {
    let trimmed = alias.trim().trim_end_matches('/');
    format!("{trimmed}/")
}

/// Strip single-line (`//`), block (`/* */`) comments, and trailing commas
/// before `}` or `]` so JSONC files (`tsconfig.json`, `components.json`) parse
/// cleanly with `serde_json`.
pub(crate) fn strip_jsonc(input: &str) -> String {
    let no_comments = strip_json_comments(input);
    strip_trailing_commas(&no_comments)
}

pub(crate) fn strip_json_comments(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;

    while let Some(c) = chars.next() {
        if in_string {
            result.push(c);
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    result.push(next);
                    chars.next();
                }
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            result.push(c);
        } else if c == '/' {
            match chars.peek() {
                Some('/') => {
                    for ch in chars.by_ref() {
                        if ch == '\n' {
                            result.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '*' && chars.peek() == Some(&'/') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => result.push(c),
            }
        } else {
            result.push(c);
        }
    }
    result
}

fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut in_string = false;
    let mut i = 0;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_string {
            result.push(ch);
            if ch == '\\' && i + ch_len < bytes.len() {
                let next = input[i + ch_len..].chars().next().unwrap();
                result.push(next);
                i += ch_len + next.len_utf8();
                continue;
            }
            if ch == '"' {
                in_string = false;
            }
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_string = true;
            result.push(ch);
            i += ch_len;
            continue;
        }
        if ch == ',' {
            let mut lookahead = i + 1;
            while lookahead < bytes.len() && bytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < bytes.len() && matches!(bytes[lookahead], b'}' | b']') {
                i += 1;
                continue;
            }
        }
        result.push(ch);
        i += ch_len;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsconfig_extends_merges_parent_paths_and_child_overrides() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.base.json"),
            r#"{
                // base config with trailing commas
                "compilerOptions": {
                    "paths": {
                        "@/*": ["./src/*"],
                        "@shared/*": ["./packages/shared/*"],
                    },
                },
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{
                "extends": "./tsconfig.base.json",
                "compilerOptions": {
                    "paths": {
                        "@/*": ["./app/*"]
                    }
                }
            }"#,
        )
        .unwrap();

        let resolved = load_tsconfig_paths(dir.path()).expect("tsconfig paths resolved");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/components/ui", Some(&resolved)),
            Some(PathBuf::from("app/components/ui"))
        );
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@shared/utils", Some(&resolved)),
            Some(PathBuf::from("packages/shared/utils"))
        );
    }

    #[test]
    fn tsconfig_extends_handles_cycles_without_stack_overflow() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"extends": "./tsconfig.a.json", "compilerOptions": {"paths": {"@/*": ["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.a.json"),
            r#"{"extends": "./tsconfig.json"}"#,
        )
        .unwrap();

        let resolved = load_tsconfig_paths(dir.path()).expect("cycle breaks cleanly");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/hooks", Some(&resolved)),
            Some(PathBuf::from("src/hooks"))
        );
    }

    #[test]
    fn resolve_slot_dir_follows_lpm_toml_then_components_json_then_framework_defaults() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"~/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("components.json"),
            r#"{
                "style": "new-york",
                "rsc": true,
                "tailwind": { "css": "src/styles/globals.css" },
                "aliases": {
                    "components": "~/components",
                    "ui": "~/components/primitives",
                    "hooks": "~/hooks",
                    "lib": "~/lib",
                    "utils": "~/lib/utils"
                },
                "registries": {
                    "@magicui": "https://magicui.design/r/{name}.json",
                    "@acme": {
                        "url": "https://ui.acme.com/r/{name}.json",
                        "headers": { "Authorization": "Bearer ${ACME_TOKEN}" }
                    }
                }
            }"#,
        )
        .unwrap();

        let cj = load_components_json(dir.path())
            .unwrap()
            .expect("components.json loaded");
        assert_eq!(
            cj.registries["@magicui"].url(),
            "https://magicui.design/r/{name}.json"
        );
        let fallback = dir.path().join("src/components");

        // components.json resolves via tsconfig `~/*` -> `src/*`.
        assert_eq!(
            resolve_slot_dir(
                dir.path(),
                DestinationSlot::Ui,
                None,
                Some(&cj),
                "vite",
                &fallback
            ),
            dir.path().join("src/components/primitives")
        );
        assert_eq!(
            resolve_slot_dir(
                dir.path(),
                DestinationSlot::Utils,
                None,
                Some(&cj),
                "vite",
                &fallback
            ),
            dir.path().join("src/lib")
        );
        assert_eq!(
            resolve_slot_dir(
                dir.path(),
                DestinationSlot::Styles,
                None,
                Some(&cj),
                "vite",
                &fallback
            ),
            dir.path().join("src/styles")
        );

        // `lpm.toml` `[add.paths]` beats `components.json`.
        let toml_paths = AddPathsProjectConfig {
            ui: Some("custom/ui".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_slot_dir(
                dir.path(),
                DestinationSlot::Ui,
                Some(&toml_paths),
                Some(&cj),
                "vite",
                &fallback
            ),
            dir.path().join("custom/ui")
        );
    }

    #[test]
    fn alias_resolution_blocks_project_escape_and_reserved_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let tsconfig = ResolvedTsconfigPaths {
            base_url: None,
            paths: vec![
                ("@escape/*".to_string(), vec!["../outside/*".to_string()]),
                ("@git/*".to_string(), vec!["./.git/*".to_string()]),
                ("@lpm/*".to_string(), vec!["./.lpm/*".to_string()]),
            ],
        };
        assert!(resolve_alias_to_project_path(dir.path(), "@escape/ui", Some(&tsconfig)).is_none());
        assert!(resolve_alias_to_project_path(dir.path(), "@git/hooks", Some(&tsconfig)).is_none());
        assert!(resolve_alias_to_project_path(dir.path(), "@lpm/state", Some(&tsconfig)).is_none());
    }

    #[test]
    fn build_shadcn_alias_rewrites_orders_longest_prefix_first() {
        let cj = ComponentsJson {
            aliases: ComponentsAliases {
                components: Some("~/components".to_string()),
                ui: Some("~/ui".to_string()),
                lib: Some("~/lib".to_string()),
                hooks: Some("~/hooks".to_string()),
                utils: Some("~/lib/cn".to_string()),
            },
            ..Default::default()
        };
        let rules = build_shadcn_alias_rewrites(&cj);
        let ui_pos = rules
            .iter()
            .position(|(from, _)| from == "@/components/ui/")
            .unwrap();
        let comp_pos = rules
            .iter()
            .position(|(from, _)| from == "@/components/")
            .unwrap();
        assert!(ui_pos < comp_pos);
        assert!(rules.iter().any(|(f, t)| f == "@ui/" && t == "~/ui/"));
        assert!(
            rules
                .iter()
                .any(|(f, t)| f == "@/lib/utils" && t == "~/lib/cn")
        );
    }
}
