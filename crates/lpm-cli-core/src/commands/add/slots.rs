//! Multi-slot destination resolution, shadcn `components.json` parsing, and
//! `tsconfig.json` / `jsconfig.json` `extends`-aware alias resolution.

use lpm_cli_config::project_config::AddPathsProjectConfig;
use lpm_common::LpmError;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 16;

/// Named destination slots shared by `lpm.config.json` and shadcn registry items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DestinationSlot {
    Ui,
    Components,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "staged for shadcn registry and lpm.config.json slot delivery"
        )
    )]
    Hooks,
    #[expect(
        dead_code,
        reason = "staged for shadcn registry and lpm.config.json slot delivery"
    )]
    Lib,
    Utils,
    Styles,
    Root,
}

impl DestinationSlot {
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

    #[expect(
        dead_code,
        reason = "staged for shadcn registry and lpm.config.json slot delivery"
    )]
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

/// Parsed subset of shadcn's `components.json` aligned with
/// `https://ui.shadcn.com/schema.json`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsJson {
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub style: Option<String>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub rsc: Option<bool>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub tsx: Option<bool>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub icon_library: Option<String>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub rtl: Option<bool>,
    #[serde(default)]
    pub tailwind: Option<ComponentsTailwind>,
    #[serde(default)]
    pub aliases: ComponentsAliases,
    #[serde(default)]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "staged for shadcn registry consumer")
    )]
    pub registries: BTreeMap<String, ComponentsRegistryEntry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsTailwind {
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub config: Option<String>,
    #[serde(default)]
    pub css: Option<String>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub base_color: Option<String>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub css_variables: Option<bool>,
    #[serde(default)]
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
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
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum ComponentsRegistryEntry {
    Url(String),
    Config(ComponentsRegistryConfig),
}

impl fmt::Debug for ComponentsRegistryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url(url) => f
                .debug_tuple("Url")
                .field(&lpm_http::redact_urls_in_text(url))
                .finish(),
            Self::Config(config) => f.debug_tuple("Config").field(config).finish(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsRegistryConfig {
    pub url: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl fmt::Debug for ComponentsRegistryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let param_keys: Vec<&str> = self.params.keys().map(String::as_str).collect();
        let header_keys: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        f.debug_struct("ComponentsRegistryConfig")
            .field("url", &lpm_http::redact_urls_in_text(&self.url))
            .field("params", &param_keys)
            .field("headers", &header_keys)
            .finish()
    }
}

impl ComponentsRegistryEntry {
    #[expect(dead_code, reason = "staged for shadcn registry consumer")]
    pub fn url(&self) -> &str {
        match self {
            Self::Url(url) => url,
            Self::Config(config) => &config.url,
        }
    }
}

/// Reads and strictly parses `<project_dir>/components.json` if present.
///
/// Returns `Ok(None)` when `components.json` does not exist.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "staged for shadcn registry consumer")
)]
pub fn load_components_json(project_dir: &Path) -> Result<Option<ComponentsJson>, LpmError> {
    let path = project_dir.join("components.json");
    let (raw, _) = match lpm_common::read_text_regular_file_capped_with_metadata(
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(result) => result,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => {
            return Err(LpmError::ProjectFile(format!(
                "failed to read {}: {error}",
                path.display()
            )));
        }
    };
    let cleaned = strip_jsonc(lpm_common::strip_utf8_bom_str(&raw));
    let parsed: ComponentsJson = serde_json::from_str(&cleaned).map_err(|error| {
        LpmError::ProjectFile(format!(
            "failed to parse {}: syntax or schema mismatch at line {}, column {}",
            path.display(),
            error.line(),
            error.column()
        ))
    })?;
    Ok(Some(parsed))
}

/// Leniently reads `aliases` and `tailwind.css` from `components.json` for
/// default-directory discovery so an unrelated schema error in `registries`
/// does not discard aliases, while still returning a warning message if the
/// file cannot be read or parsed as JSON.
pub(crate) fn load_components_json_for_paths(
    project_dir: &Path,
) -> (Option<ComponentsJson>, Option<String>) {
    let path = project_dir.join("components.json");
    let (raw, _) = match lpm_common::read_text_regular_file_capped_with_metadata(
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(result) => result,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return (None, None),
        Err(error) => {
            return (
                None,
                Some(format!("ignoring unreadable components.json: {error}")),
            );
        }
    };
    let cleaned = strip_jsonc(lpm_common::strip_utf8_bom_str(&raw));
    let doc: serde_json::Value = match serde_json::from_str(&cleaned) {
        Ok(value) => value,
        Err(error) => {
            return (
                None,
                Some(format!(
                    "ignoring invalid components.json (line {}, column {})",
                    error.line(),
                    error.column()
                )),
            );
        }
    };
    let Some(obj) = doc.as_object() else {
        return (
            None,
            Some("ignoring components.json: root value must be a JSON object".to_string()),
        );
    };

    let aliases = obj
        .get("aliases")
        .and_then(|v| serde_json::from_value::<ComponentsAliases>(v.clone()).ok())
        .unwrap_or_default();
    let tailwind = obj
        .get("tailwind")
        .and_then(|v| v.as_object())
        .map(|tw| ComponentsTailwind {
            css: tw.get("css").and_then(|v| v.as_str()).map(str::to_owned),
            ..Default::default()
        });
    let registries = obj
        .get("registries")
        .and_then(|v| {
            serde_json::from_value::<BTreeMap<String, ComponentsRegistryEntry>>(v.clone()).ok()
        })
        .unwrap_or_default();

    (
        Some(ComponentsJson {
            tailwind,
            aliases,
            registries,
            ..Default::default()
        }),
        None,
    )
}

/// Merged `compilerOptions.paths` and `baseUrl` loaded from `tsconfig.json` or
/// `jsconfig.json`, following TypeScript `extends` semantics.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedTsconfigPaths {
    pub(crate) base_url: Option<PathBuf>,
    pub(crate) paths: Vec<(String, Vec<String>)>,
}

type RawTsconfigPaths = Vec<(String, Vec<String>)>;

#[derive(Default)]
struct RawTsconfigMerge {
    /// `(raw_base_url, declaring_config_dir)`
    base_url: Option<(String, PathBuf)>,
    /// `(raw_paths_entries, declaring_config_dir)` — replaced wholesale when a
    /// child declares `compilerOptions.paths`, matching TypeScript.
    paths: Option<(RawTsconfigPaths, PathBuf)>,
}

/// Loads `compilerOptions.paths` and `baseUrl` from `tsconfig.json` or
/// `jsconfig.json` in `project_dir`, following `extends` chains bounded by
/// `containment_root` (workspace root when present, otherwise `project_dir`).
pub(crate) fn load_tsconfig_paths(
    project_dir: &Path,
    containment_root: Option<&Path>,
) -> Option<ResolvedTsconfigPaths> {
    let project_canonical = project_dir.canonicalize().ok()?;
    let boundary = containment_root
        .and_then(|root| root.canonicalize().ok())
        .filter(|root| project_canonical.starts_with(root))
        .unwrap_or_else(|| project_canonical.clone());

    for config_name in ["tsconfig.json", "jsconfig.json"] {
        let config_path = project_canonical.join(config_name);
        let mut visiting = HashSet::new();
        let Some(raw) = load_tsconfig_raw(&config_path, &boundary, 0, &mut visiting) else {
            continue;
        };
        let resolved = finalize_tsconfig(&project_canonical, &project_canonical, raw);
        if !resolved.paths.is_empty() || resolved.base_url.is_some() {
            return Some(resolved);
        }
    }
    None
}

fn load_tsconfig_raw(
    config_path: &Path,
    boundary: &Path,
    depth: usize,
    visiting: &mut HashSet<PathBuf>,
) -> Option<RawTsconfigMerge> {
    if depth >= MAX_TSCONFIG_EXTENDS_DEPTH {
        return None;
    }
    let canonical = config_path.canonicalize().ok()?;
    if !canonical.starts_with(boundary) {
        return None;
    }
    // Track only the active recursion chain so diamond `extends` merge left-to-right.
    if !visiting.insert(canonical.clone()) {
        return None;
    }

    let result = (|| {
        let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
            &canonical,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()?;
        let cleaned = strip_jsonc(lpm_common::strip_utf8_bom_str(&content));
        let doc: serde_json::Value = serde_json::from_str(&cleaned).ok()?;
        let config_dir = canonical.parent()?.to_path_buf();

        let mut merged = RawTsconfigMerge::default();

        if let Some(extends) = doc.get("extends") {
            let parents: Vec<&str> = match extends {
                serde_json::Value::String(s) => vec![s.as_str()],
                serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_str()).collect(),
                _ => Vec::new(),
            };
            for parent_spec in parents {
                if let Some(parent_path) = resolve_extends_path(&config_dir, boundary, parent_spec)
                    && let Some(parent_raw) =
                        load_tsconfig_raw(&parent_path, boundary, depth + 1, visiting)
                {
                    if parent_raw.base_url.is_some() {
                        merged.base_url = parent_raw.base_url;
                    }
                    if parent_raw.paths.is_some() {
                        merged.paths = parent_raw.paths;
                    }
                }
            }
        }

        if let Some(compiler_options) = doc.get("compilerOptions").and_then(|v| v.as_object()) {
            if let Some(base) = compiler_options.get("baseUrl").and_then(|v| v.as_str()) {
                merged.base_url = Some((base.to_owned(), config_dir.clone()));
            }
            if let Some(paths_obj) = compiler_options.get("paths").and_then(|v| v.as_object()) {
                // TypeScript replaces the entire `paths` map when declared in a child config.
                let mut entries = Vec::with_capacity(paths_obj.len());
                for (key, value) in paths_obj {
                    let Some(arr) = value.as_array() else {
                        continue;
                    };
                    let targets: Vec<String> = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    if !targets.is_empty() {
                        entries.push((key.clone(), targets));
                    }
                }
                merged.paths = Some((entries, config_dir));
            }
        }

        Some(merged)
    })();

    visiting.remove(&canonical);
    result
}

fn finalize_tsconfig(
    project_canonical: &Path,
    root_config_dir: &Path,
    raw: RawTsconfigMerge,
) -> ResolvedTsconfigPaths {
    let resolved_base_abs: Option<PathBuf> = raw.base_url.as_ref().and_then(|(raw_base, decl)| {
        resolve_config_dir_or_relative(root_config_dir, decl, raw_base)
    });

    let base_url_rel = resolved_base_abs.as_deref().and_then(|abs| {
        let rel = pathdiff::diff_paths(abs, project_canonical)?;
        normalize_relative_path(&rel.to_string_lossy().replace('\\', "/"))
    });

    let mut paths = Vec::new();
    if let Some((entries, paths_decl_dir)) = raw.paths {
        let default_base = resolved_base_abs.as_deref().unwrap_or(&paths_decl_dir);
        for (key, targets) in entries {
            let mut rebased = Vec::with_capacity(targets.len());
            for target in targets {
                if let Some(pattern) =
                    rebase_target_pattern(project_canonical, root_config_dir, default_base, &target)
                {
                    rebased.push(pattern);
                }
            }
            if !rebased.is_empty() {
                paths.push((key, rebased));
            }
        }
    }

    ResolvedTsconfigPaths {
        base_url: base_url_rel,
        paths,
    }
}

fn resolve_config_dir_or_relative(
    root_config_dir: &Path,
    declaring_dir: &Path,
    raw: &str,
) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return None;
    }
    if let Some(rest) = strip_config_dir_token(trimmed) {
        return Some(join_normalized_abs(root_config_dir, rest));
    }
    if Path::new(trimmed).is_absolute() || lpm_source_config::starts_with_drive(trimmed) {
        return None;
    }
    Some(join_normalized_abs(declaring_dir, trimmed))
}

fn strip_config_dir_token(raw: &str) -> Option<&str> {
    if raw == "${configDir}" {
        return Some("");
    }
    raw.strip_prefix("${configDir}/")
}

fn join_normalized_abs(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}

fn rebase_target_pattern(
    project_canonical: &Path,
    root_config_dir: &Path,
    default_base: &Path,
    raw_pattern: &str,
) -> Option<String> {
    if raw_pattern.contains('\0') || raw_pattern.contains('\\') {
        return None;
    }
    // `${configDir}` always substitutes the root config's directory and bypasses `baseUrl`.
    let (base_dir, rel_pattern) = if let Some(rest) = strip_config_dir_token(raw_pattern) {
        (root_config_dir, rest)
    } else {
        if Path::new(raw_pattern).is_absolute()
            || raw_pattern.starts_with('/')
            || lpm_source_config::starts_with_drive(raw_pattern)
        {
            return None;
        }
        (default_base, raw_pattern)
    };

    if base_dir == project_canonical {
        return Some(rel_pattern.to_string());
    }
    let rel_base = pathdiff::diff_paths(base_dir, project_canonical)?;
    let clean_pattern = rel_pattern.strip_prefix("./").unwrap_or(rel_pattern);
    if clean_pattern.is_empty() || clean_pattern == "." {
        let rendered = rel_base.to_string_lossy().replace('\\', "/");
        return Some(if rendered.is_empty() {
            ".".to_string()
        } else if rendered.starts_with("./") || rendered.starts_with("../") {
            rendered
        } else {
            format!("./{rendered}")
        });
    }
    let combined = rel_base.join(clean_pattern);
    let rendered = combined.to_string_lossy().replace('\\', "/");
    if rendered.starts_with("./") || rendered.starts_with("../") {
        Some(rendered)
    } else {
        Some(format!("./{rendered}"))
    }
}

fn resolve_extends_path(config_dir: &Path, boundary: &Path, spec: &str) -> Option<PathBuf> {
    let spec = spec.trim();
    if spec.is_empty()
        || spec.contains('\0')
        || spec.contains('\\')
        || spec.starts_with('/')
        || Path::new(spec).is_absolute()
        || lpm_source_config::starts_with_drive(spec)
    {
        return None;
    }

    if spec.starts_with("./") || spec.starts_with("../") || spec == "." {
        let candidate = config_dir.join(spec);
        return probe_tsconfig_candidate(&candidate, boundary);
    }

    // Bare or scoped package specifier: reject `..` traversal and search
    // `node_modules` walking up from `config_dir` to `boundary`.
    if Path::new(spec)
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return None;
    }

    let mut cursor = Some(config_dir);
    while let Some(dir) = cursor {
        let candidate = dir.join("node_modules").join(spec);
        if let Some(found) = probe_tsconfig_candidate(&candidate, boundary) {
            return Some(found);
        }
        if dir == boundary {
            break;
        }
        cursor = dir.parent().filter(|parent| parent.starts_with(boundary));
    }
    None
}

fn probe_tsconfig_candidate(candidate: &Path, boundary: &Path) -> Option<PathBuf> {
    let check = |path: PathBuf| -> Option<PathBuf> {
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let canonical = path.canonicalize().ok()?;
        canonical.starts_with(boundary).then_some(canonical)
    };

    if let Some(found) = check(candidate.to_path_buf()) {
        return Some(found);
    }
    if !candidate.to_string_lossy().ends_with(".json") {
        let mut with_json = candidate.as_os_str().to_os_string();
        with_json.push(".json");
        if let Some(found) = check(PathBuf::from(with_json)) {
            return Some(found);
        }
    }
    check(candidate.join("tsconfig.json"))
}

enum TsconfigAliasMatch {
    Safe(PathBuf),
    Unsafe,
    NoMatch,
}

/// Resolves an import alias (such as `"@/components/ui"` or `"~/lib"`) to a
/// project-relative filesystem path using `tsconfig.json` / `jsconfig.json`
/// `paths`, falling back to conventional `@/` / `~/` mapping only when no
/// `tsconfig` pattern matched.
///
/// Returns `None` if the resolved path would escape `project_dir`, hits a
/// reserved directory, or cannot be resolved.
pub(crate) fn resolve_alias_to_project_path(
    project_dir: &Path,
    alias: &str,
    tsconfig: Option<&ResolvedTsconfigPaths>,
) -> Option<PathBuf> {
    let alias = alias.trim().trim_end_matches('/');
    if alias.is_empty() {
        return None;
    }

    if let Some(tsconfig) = tsconfig {
        match match_tsconfig_alias(alias, tsconfig) {
            TsconfigAliasMatch::Safe(resolved) => return sanitize_project_relative(resolved),
            TsconfigAliasMatch::Unsafe => return None,
            TsconfigAliasMatch::NoMatch => {}
        }
    }

    if let Some(rest) = alias
        .strip_prefix("@/")
        .or_else(|| alias.strip_prefix("~/"))
    {
        let base = if project_dir.join("src").is_dir() && rest != "src" && !rest.starts_with("src/")
        {
            PathBuf::from("src").join(rest)
        } else {
            PathBuf::from(rest)
        };
        return sanitize_project_relative(base);
    }

    if !alias.starts_with('@') && !alias.starts_with('#') && !alias.starts_with('~') {
        if let Some(base_url) = tsconfig.and_then(|t| t.base_url.as_deref()) {
            return sanitize_project_relative(base_url.join(alias));
        }
        return sanitize_project_relative(PathBuf::from(alias));
    }

    None
}

fn match_tsconfig_alias(alias: &str, tsconfig: &ResolvedTsconfigPaths) -> TsconfigAliasMatch {
    // Exact match wins; otherwise TypeScript ranks wildcard patterns by longest
    // literal prefix (preserving declaration order on ties) and skips bare `*`.
    let mut best_wildcard: Option<(usize, Option<PathBuf>)> = None;

    for (pattern, targets) in &tsconfig.paths {
        let Some(first_target) = targets.first() else {
            continue;
        };
        if !pattern.contains('*') {
            if pattern == alias {
                return match normalize_relative_path(first_target) {
                    Some(norm) => TsconfigAliasMatch::Safe(norm),
                    None => TsconfigAliasMatch::Unsafe,
                };
            }
            continue;
        }
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if suffix.contains('*') || (prefix.is_empty() && suffix.is_empty()) {
            continue;
        }

        let matched = if let Some(after_prefix) = alias.strip_prefix(prefix)
            && let Some(mid) = after_prefix.strip_suffix(suffix)
        {
            Some(mid)
        } else if suffix.is_empty() && prefix.strip_suffix('/') == Some(alias) {
            Some("")
        } else {
            None
        };

        if let Some(matched) = matched {
            let replaced = first_target.replacen('*', matched, 1);
            let norm = normalize_relative_path(&replaced);
            let score = prefix.len();
            if best_wildcard
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best_wildcard = Some((score, norm));
            }
        }
    }

    match best_wildcard {
        Some((_, Some(path))) => TsconfigAliasMatch::Safe(path),
        Some((_, None)) => TsconfigAliasMatch::Unsafe,
        None => TsconfigAliasMatch::NoMatch,
    }
}

fn normalize_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.contains('\\') || lpm_source_config::starts_with_drive(raw) {
        return None;
    }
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
    let raw = path.to_string_lossy();
    if raw.contains('\\') || lpm_source_config::starts_with_drive(&raw) {
        return None;
    }
    let normalized = normalize_relative_path(&raw)?;
    if normalized.as_os_str().is_empty() {
        return None;
    }
    if normalized.components().any(|c| {
        matches!(c, Component::Normal(name) if lpm_common::project_state::is_project_state_name(name)
            || name.to_str().is_some_and(lpm_common::names::is_git_dir_name))
    }) {
        return None;
    }
    Some(normalized)
}

/// Resolves the destination directory for a [`DestinationSlot`] using a
/// preloaded `ResolvedTsconfigPaths`.
///
/// Precedence:
/// 1. `lpm.toml` `[add.paths].<slot>`
/// 2. `components.json` `aliases.<slot>` (or `tailwind.css` parent for `Styles`)
///    resolved via `tsconfig.json` / `jsconfig.json`
/// 3. For `Components`, `fallback_target_dir` (`detect_default_install_dir`);
///    for other slots, framework defaults derived consistently with the layout
pub(crate) fn resolve_slot_dir_with_tsconfig(
    project_dir: &Path,
    slot: DestinationSlot,
    lpm_toml_paths: Option<&AddPathsProjectConfig>,
    components_json: Option<&ComponentsJson>,
    tsconfig: Option<&ResolvedTsconfigPaths>,
    framework: &str,
    fallback_target_dir: &Path,
) -> PathBuf {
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
                // `aliases.utils` conventionally names a file (e.g. `@/lib/utils`);
                // when the resolved path is not an existing directory and has a
                // parent directory, map `DestinationSlot::Utils` to that parent.
                if slot == DestinationSlot::Utils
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

    if slot == DestinationSlot::Components {
        return fallback_target_dir.to_path_buf();
    }

    if let Some(default_rel) = default_slot_relative_dir(project_dir, slot, framework) {
        return project_dir.join(default_rel);
    }

    fallback_target_dir.to_path_buf()
}

fn default_slot_relative_dir(
    project_dir: &Path,
    slot: DestinationSlot,
    framework: &str,
) -> Option<PathBuf> {
    let base_prefix = match framework {
        "next-app" => {
            if project_dir.join("components").is_dir() {
                ""
            } else {
                "src"
            }
        }
        "react-router" => {
            if project_dir.join("app").is_dir() {
                "app"
            } else {
                "src"
            }
        }
        "tanstack-start" => {
            if project_dir.join("src").is_dir() {
                "src"
            } else if project_dir.join("app").is_dir() {
                "app"
            } else {
                "src"
            }
        }
        "next-pages" | "vite" | "remix" | "astro" => "src",
        _ => {
            if project_dir.join("src/components").is_dir() {
                "src"
            } else if project_dir.join("components").is_dir() {
                ""
            } else if project_dir.join("src").is_dir() {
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
/// aliases for multi-prefix import rewriting (longest prefix first), retaining
/// identity rules so unchanged specific slots are never clobbered by shorter
/// parent rules.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "staged for shadcn registry consumer")
)]
pub fn build_shadcn_alias_rewrites(components_json: &ComponentsJson) -> Vec<(String, String)> {
    let mut rules: Vec<(String, String)> = Vec::new();
    let aliases = &components_json.aliases;

    let components_prefix = aliases
        .components
        .as_deref()
        .and_then(normalize_dir_alias)
        .unwrap_or_else(|| "@/components/".to_string());
    let ui_prefix = aliases
        .ui
        .as_deref()
        .and_then(normalize_dir_alias)
        .unwrap_or_else(|| format!("{components_prefix}ui/"));
    let lib_prefix = aliases
        .lib
        .as_deref()
        .and_then(normalize_dir_alias)
        .unwrap_or_else(|| "@/lib/".to_string());
    let hooks_prefix = aliases
        .hooks
        .as_deref()
        .and_then(normalize_dir_alias)
        .unwrap_or_else(|| "@/hooks/".to_string());

    rules.push(("@ui/".to_string(), ui_prefix.clone()));
    rules.push(("@components/".to_string(), components_prefix.clone()));
    rules.push(("@lib/".to_string(), lib_prefix.clone()));
    rules.push(("@hooks/".to_string(), hooks_prefix.clone()));

    let utils_target = aliases
        .utils
        .as_deref()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .unwrap_or("@/lib/utils");
    rules.push(("@/lib/utils".to_string(), utils_target.to_string()));
    rules.push(("@/components/ui/".to_string(), ui_prefix));
    rules.push(("@/components/".to_string(), components_prefix));
    rules.push(("@/lib/".to_string(), lib_prefix));
    rules.push(("@/hooks/".to_string(), hooks_prefix));

    rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    rules.dedup_by(|a, b| a.0 == b.0);
    rules
}

fn normalize_dir_alias(alias: &str) -> Option<String> {
    let trimmed = alias.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(format!("{trimmed}/"))
}

/// Strip single-line (`//`), block (`/* */`) comments, and trailing commas
/// before `}` or `]` so JSONC files (`tsconfig.json`, `components.json`) parse
/// cleanly with `serde_json`.
pub(crate) fn strip_jsonc(input: &str) -> String {
    let no_comments = strip_json_comments(input);
    strip_trailing_commas(&no_comments)
}

fn strip_json_comments(input: &str) -> String {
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
    fn tsconfig_child_paths_replace_inherited_paths_and_inherit_base_url() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.base.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": "./src",
                    "paths": {
                        "@/*": ["./legacy/*"],
                        "@shared/*": ["./shared/*"],
                    },
                },
            }"#,
        )
        .unwrap();
        // Dotted extensionless extends (`./tsconfig.base`) resolves to `tsconfig.base.json`.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{
                "extends": "./tsconfig.base",
                "compilerOptions": {
                    "paths": {
                        "~/*": ["./*"]
                    }
                }
            }"#,
        )
        .unwrap();

        let resolved = load_tsconfig_paths(dir.path(), None).expect("tsconfig paths resolved");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "~/components/ui", Some(&resolved)),
            Some(PathBuf::from("src/components/ui"))
        );
        // Inherited `@shared/*` was replaced wholesale by child's `paths`.
        assert!(
            resolve_alias_to_project_path(dir.path(), "@shared/utils", Some(&resolved)).is_none()
        );
    }

    #[test]
    fn tsconfig_config_dir_token_resolves_against_root_config_and_bypasses_base_url() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        std::fs::write(
            dir.path().join("config/base.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": "./ignored-sub",
                    "paths": {
                        "@/*": ["${configDir}/src/*"]
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"extends": "./config/base.json"}"#,
        )
        .unwrap();

        let resolved = load_tsconfig_paths(dir.path(), None).expect("resolved");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/components/ui", Some(&resolved)),
            Some(PathBuf::from("src/components/ui"))
        );
    }

    #[test]
    fn tsconfig_diamond_extends_merges_left_to_right_and_breaks_cycles() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.d.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./from-d/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.b.json"),
            r#"{"extends":"./tsconfig.d.json","compilerOptions":{"paths":{"@/*":["./from-b/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.c.json"),
            r#"{"extends":"./tsconfig.d.json"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"extends":["./tsconfig.b.json","./tsconfig.c.json"]}"#,
        )
        .unwrap();

        let resolved = load_tsconfig_paths(dir.path(), None).expect("diamond resolves");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/ui", Some(&resolved)),
            Some(PathBuf::from("from-d/ui"))
        );

        // Cycle still breaks safely.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"extends":"./tsconfig.a.json","compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tsconfig.a.json"),
            r#"{"extends":"./tsconfig.json"}"#,
        )
        .unwrap();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("cycle breaks");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/hooks", Some(&resolved)),
            Some(PathBuf::from("src/hooks"))
        );
    }

    #[test]
    fn tsconfig_extends_walks_hoisted_node_modules_within_boundary_and_blocks_escapes() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("secret.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./secret/*"]}}}"#,
        )
        .unwrap();
        let member = workspace.path().join("apps/web");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(workspace.path().join("node_modules/@acme/tsconfig")).unwrap();
        std::fs::write(
            workspace
                .path()
                .join("node_modules/@acme/tsconfig/base.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["${configDir}/src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("tsconfig.json"),
            r#"{"extends":"@acme/tsconfig/base.json"}"#,
        )
        .unwrap();

        let resolved =
            load_tsconfig_paths(&member, Some(workspace.path())).expect("hoisted extends works");
        assert_eq!(
            resolve_alias_to_project_path(&member, "@/ui", Some(&resolved)),
            Some(PathBuf::from("src/ui"))
        );

        // Absolute path or traversal outside boundary is rejected.
        let abs = outside.path().join("secret.json");
        std::fs::write(
            member.join("tsconfig.json"),
            serde_json::json!({ "extends": abs.to_string_lossy() }).to_string(),
        )
        .unwrap();
        assert!(load_tsconfig_paths(&member, Some(workspace.path())).is_none());
    }

    #[test]
    fn alias_resolution_blocks_escaping_tsconfig_without_falling_back_and_supports_bare_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let tsconfig = ResolvedTsconfigPaths {
            base_url: None,
            paths: vec![
                ("@/*".to_string(), vec!["../outside/*".to_string()]),
                (
                    "@components/*".to_string(),
                    vec!["./src/components/*".to_string()],
                ),
                ("@/*/components".to_string(), vec!["./wrong/*".to_string()]),
                ("@/ui/*".to_string(), vec!["./right/*".to_string()]),
            ],
        };
        // Explicit escaping `@/*` must NOT fall back to `@/` default mapping.
        assert!(resolve_alias_to_project_path(dir.path(), "@/other", Some(&tsconfig)).is_none());
        // Bare prefix alias `@components` matches `@components/*`.
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@components", Some(&tsconfig)),
            Some(PathBuf::from("src/components"))
        );
        // Longer literal prefix `@/ui/` wins over `@/` + `/components`.
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/ui/components", Some(&tsconfig)),
            Some(PathBuf::from("right/components"))
        );
    }

    #[test]
    fn resolve_slot_dir_follows_precedence_and_preserves_components_fallback() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("components")).unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            "\u{FEFF}{\"compilerOptions\":{\"paths\":{\"~/*\":[\"./src/*\"]}}}",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("components.json"),
            "\u{FEFF}{\n\
                \"style\": \"new-york\",\n\
                \"rsc\": true,\n\
                \"tailwind\": { \"css\": \"src/styles/globals.css\" },\n\
                \"aliases\": {\n\
                    \"components\": \"~/components\",\n\
                    \"ui\": \"~/components/primitives\",\n\
                    \"hooks\": \"~/hooks\",\n\
                    \"lib\": \"~/lib\",\n\
                    \"utils\": \"~/lib/utils\"\n\
                },\n\
                \"registries\": {\n\
                    \"@acme\": {\n\
                        \"url\": \"https://user:secret@ui.acme.com/r/{name}.json\",\n\
                        \"headers\": { \"Authorization\": \"Bearer top-secret-value\" }\n\
                    }\n\
                }\n\
            }",
        )
        .unwrap();

        let cj = load_components_json(dir.path())
            .unwrap()
            .expect("components.json with BOM loaded");
        let debug_str = format!("{:?}", cj.registries["@acme"]);
        assert!(!debug_str.contains("top-secret-value"), "{debug_str}");
        assert!(!debug_str.contains("user:secret"), "{debug_str}");

        let tsconfig = load_tsconfig_paths(dir.path(), None);
        let fallback = dir.path().join("components");

        assert_eq!(
            resolve_slot_dir_with_tsconfig(
                dir.path(),
                DestinationSlot::Ui,
                None,
                Some(&cj),
                tsconfig.as_ref(),
                "vite",
                &fallback
            ),
            dir.path().join("src/components/primitives")
        );
        assert_eq!(
            resolve_slot_dir_with_tsconfig(
                dir.path(),
                DestinationSlot::Utils,
                None,
                Some(&cj),
                tsconfig.as_ref(),
                "vite",
                &fallback
            ),
            dir.path().join("src/lib")
        );

        // Unrelated `[add.paths].hooks` leaves `Components` at `fallback` when no `components` alias exists.
        let hooks_only = AddPathsProjectConfig {
            hooks: Some("src/hooks".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_slot_dir_with_tsconfig(
                dir.path(),
                DestinationSlot::Components,
                Some(&hooks_only),
                None,
                tsconfig.as_ref(),
                "unknown",
                &fallback
            ),
            fallback
        );
        // Framework default is used for `Hooks` when neither `lpm.toml` nor `components.json` sets it.
        assert_eq!(
            resolve_slot_dir_with_tsconfig(
                dir.path(),
                DestinationSlot::Hooks,
                None,
                None,
                tsconfig.as_ref(),
                "vite",
                &fallback
            ),
            dir.path().join("src/hooks")
        );
    }

    #[test]
    fn build_shadcn_alias_rewrites_keeps_identity_rules_and_ignores_blank_aliases() {
        let cj = ComponentsJson {
            aliases: ComponentsAliases {
                components: Some("~/components".to_string()),
                ui: Some("@/components/ui".to_string()),
                lib: Some("   ".to_string()),
                hooks: Some("~/hooks".to_string()),
                utils: Some("@/lib/utils".to_string()),
            },
            ..Default::default()
        };
        let rules = build_shadcn_alias_rewrites(&cj);
        // Identity rule for `@/components/ui/` is retained ahead of `@/components/`.
        let ui_pos = rules
            .iter()
            .position(|(f, t)| f == "@/components/ui/" && t == "@/components/ui/")
            .expect("identity ui rule kept");
        let comp_pos = rules
            .iter()
            .position(|(f, t)| f == "@/components/" && t == "~/components/")
            .expect("components rule present");
        assert!(ui_pos < comp_pos);
        // Blank `lib` alias falls back to `@/lib/`, never `/`.
        assert!(rules.iter().any(|(f, t)| f == "@lib/" && t == "@/lib/"));
    }
}
