//! Multi-slot destination resolution, shadcn `components.json` parsing, and
//! `tsconfig.json` / `jsconfig.json` `extends`-aware alias resolution.

use lpm_cli_config::project_config::AddPathsProjectConfig;
use lpm_common::LpmError;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 16;
const MAX_TSCONFIG_TOTAL_LOADS: usize = 64;
const MAX_TSCONFIG_TOTAL_EDGES: usize = 256;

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

impl From<lpm_source_config::FileSlot> for DestinationSlot {
    fn from(slot: lpm_source_config::FileSlot) -> Self {
        match slot {
            lpm_source_config::FileSlot::Ui => Self::Ui,
            lpm_source_config::FileSlot::Components => Self::Components,
            lpm_source_config::FileSlot::Hooks => Self::Hooks,
            lpm_source_config::FileSlot::Lib => Self::Lib,
            lpm_source_config::FileSlot::Utils => Self::Utils,
            lpm_source_config::FileSlot::Styles => Self::Styles,
            lpm_source_config::FileSlot::Root => Self::Root,
        }
    }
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
    pub style: Option<String>,
    #[serde(default)]
    #[expect(dead_code, reason = "deserialized from components.json schema")]
    pub rsc: Option<bool>,
    #[serde(default)]
    pub tsx: Option<bool>,
    #[serde(default)]
    pub icon_library: Option<String>,
    #[serde(default)]
    pub rtl: Option<bool>,
    #[serde(default)]
    pub menu_color: Option<String>,
    #[serde(default)]
    pub menu_accent: Option<String>,
    #[serde(default)]
    pub tailwind: Option<ComponentsTailwind>,
    #[serde(default)]
    pub aliases: ComponentsAliases,
    #[serde(default)]
    pub registries: BTreeMap<String, ComponentsRegistryEntry>,
    /// All registry namespace keys present in `components.json > registries`,
    /// including malformed entries, so `Auto` disambiguation fails closed
    /// instead of silently falling through to public npm.
    #[serde(skip)]
    pub raw_registry_keys: BTreeSet<String>,
    /// True when `components.json` declared `"registries"` with a non-object
    /// value (such as an array or string), so `Auto` disambiguation fails
    /// closed for scoped packages instead of falling through to public npm.
    #[serde(skip)]
    pub registries_malformed: bool,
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
        let raw = match slot {
            DestinationSlot::Ui => self.ui.as_deref(),
            DestinationSlot::Components => self.components.as_deref(),
            DestinationSlot::Hooks => self.hooks.as_deref(),
            DestinationSlot::Lib => self.lib.as_deref(),
            DestinationSlot::Utils => self.utils.as_deref(),
            DestinationSlot::Styles | DestinationSlot::Root => None,
        };
        raw.map(str::trim).filter(|s| !s.is_empty())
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

    let mut warnings: Vec<String> = Vec::new();
    let mut aliases = ComponentsAliases::default();
    if let Some(aliases_val) = obj.get("aliases") {
        if let Some(aliases_obj) = aliases_val.as_object() {
            let mut read_alias = |field: &str| -> Option<String> {
                match aliases_obj.get(field) {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(s)) => Some(s.clone()),
                    Some(_) => {
                        warnings.push(format!(
                            "ignoring non-string components.json aliases.{field}"
                        ));
                        None
                    }
                }
            };
            aliases.components = read_alias("components");
            aliases.utils = read_alias("utils");
            aliases.ui = read_alias("ui");
            aliases.lib = read_alias("lib");
            aliases.hooks = read_alias("hooks");
        } else if !aliases_val.is_null() {
            warnings.push("ignoring malformed components.json aliases (expected object)".into());
        }
    }
    let tailwind = match obj.get("tailwind") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(tw)) => {
            let config = match tw.get("config") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    warnings.push("ignoring non-string components.json tailwind.config".into());
                    None
                }
            };
            let css = match tw.get("css") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    warnings.push("ignoring non-string components.json tailwind.css".into());
                    None
                }
            };
            let base_color = match tw.get("baseColor") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(_) => None,
            };
            let css_variables = match tw.get("cssVariables") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::Bool(b)) => Some(*b),
                Some(_) => None,
            };
            let prefix = match tw.get("prefix") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(_) => None,
            };
            Some(ComponentsTailwind {
                config,
                css,
                base_color,
                css_variables,
                prefix,
            })
        }
        Some(_) => {
            warnings.push("ignoring malformed components.json tailwind (expected object)".into());
            None
        }
    };
    let style = match obj.get("style") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            warnings.push("ignoring non-string components.json style".into());
            None
        }
    };
    let rsc = obj.get("rsc").and_then(serde_json::Value::as_bool);
    let tsx = obj.get("tsx").and_then(serde_json::Value::as_bool);
    let icon_library = obj
        .get("iconLibrary")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let rtl = obj.get("rtl").and_then(serde_json::Value::as_bool);
    let menu_color = obj
        .get("menuColor")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let menu_accent = obj
        .get("menuAccent")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut registries = BTreeMap::new();
    let mut raw_registry_keys = BTreeSet::new();
    let mut registries_malformed = false;
    match obj.get("registries") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(reg_obj)) => {
            for (ns, val) in reg_obj {
                raw_registry_keys.insert(ns.clone());
                match serde_json::from_value::<ComponentsRegistryEntry>(val.clone()) {
                    Ok(entry) => {
                        registries.insert(ns.clone(), entry);
                    }
                    Err(_) => {
                        warnings.push(format!(
                            "ignoring malformed components.json registries.{ns} entry"
                        ));
                    }
                }
            }
        }
        Some(_) => {
            registries_malformed = true;
            warnings.push("ignoring malformed components.json registries (expected object)".into());
        }
    }

    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
    (
        Some(ComponentsJson {
            style,
            rsc,
            tsx,
            icon_library,
            rtl,
            menu_color,
            menu_accent,
            tailwind,
            aliases,
            registries,
            raw_registry_keys,
            registries_malformed,
        }),
        warning,
    )
}

/// Merged `compilerOptions.paths` and `baseUrl` loaded from `tsconfig.json` or
/// `jsconfig.json`, following TypeScript `extends` semantics.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedTsconfigPaths {
    pub(crate) base_url: Option<PathBuf>,
    /// True when `compilerOptions.baseUrl` was declared in tsconfig but
    /// resolved outside the project or failed validation. Prevents bare
    /// aliases from falling back to project-root resolution.
    pub(crate) base_url_invalid: bool,
    /// Ordered `(pattern, targets)` entries. Rejected targets stay as `None`
    /// so primary-target precedence, unsafe-match rejection, and alias
    /// shadowing checks match TypeScript.
    pub(crate) paths: Vec<(String, Vec<Option<String>>)>,
}

type RawTsconfigPaths = Vec<(String, Vec<String>)>;

#[derive(Clone, Default)]
struct RawTsconfigMerge {
    /// `(raw_base_url, declaring_config_dir)`
    base_url: Option<Rc<(String, PathBuf)>>,
    /// `(raw_paths_entries, declaring_config_dir)` — replaced wholesale when a
    /// child declares `compilerOptions.paths`, matching TypeScript.
    paths: Option<Rc<(RawTsconfigPaths, PathBuf)>>,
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
        let Ok(canonical) = config_path.canonicalize() else {
            continue;
        };
        let mut visiting = HashSet::new();
        let mut cache = HashMap::new();
        let mut remaining_loads = MAX_TSCONFIG_TOTAL_LOADS;
        let mut remaining_edges = MAX_TSCONFIG_TOTAL_EDGES;
        let Some((raw, _)) = load_tsconfig_raw(
            canonical,
            &boundary,
            0,
            &mut visiting,
            &mut cache,
            &mut remaining_loads,
            &mut remaining_edges,
        ) else {
            continue;
        };
        let resolved = finalize_tsconfig(&project_canonical, &project_canonical, &raw);
        if !resolved.paths.is_empty() || resolved.base_url.is_some() || resolved.base_url_invalid {
            return Some(resolved);
        }
    }
    None
}

fn load_tsconfig_raw(
    canonical: PathBuf,
    boundary: &Path,
    depth: usize,
    visiting: &mut HashSet<PathBuf>,
    cache: &mut HashMap<PathBuf, Option<Rc<RawTsconfigMerge>>>,
    remaining_loads: &mut usize,
    remaining_edges: &mut usize,
) -> Option<(Rc<RawTsconfigMerge>, bool)> {
    if depth >= MAX_TSCONFIG_EXTENDS_DEPTH {
        return None;
    }
    if !canonical.starts_with(boundary) {
        return None;
    }
    // Track the active recursion stack so diamond `extends` merge left-to-right,
    // while memoizing acyclic subtrees and bounding total loads/edges to prevent DAG DoS.
    if !visiting.insert(canonical.clone()) {
        return None;
    }
    if let Some(cached) = cache.get(&canonical) {
        visiting.remove(&canonical);
        return cached.as_ref().map(|merged| (Rc::clone(merged), false));
    }
    if *remaining_loads == 0 {
        visiting.remove(&canonical);
        return None;
    }
    *remaining_loads -= 1;

    let mut hit_cycle_or_cap = false;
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
            let raw_parents: Vec<&str> = match extends {
                serde_json::Value::String(s) => vec![s.as_str()],
                serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_str()).collect(),
                _ => Vec::new(),
            };
            // Deduplicate repeated parent specs keeping the last occurrence
            // (preserving TypeScript's left-to-right last-write-wins merge order).
            let mut seen_specs = HashSet::with_capacity(raw_parents.len());
            let mut parents: Vec<&str> = Vec::with_capacity(raw_parents.len());
            for &spec in raw_parents.iter().rev() {
                if seen_specs.insert(spec) {
                    parents.push(spec);
                }
            }
            parents.reverse();

            for parent_spec in parents {
                if depth + 1 >= MAX_TSCONFIG_EXTENDS_DEPTH {
                    hit_cycle_or_cap = true;
                    break;
                }
                if *remaining_edges == 0 {
                    hit_cycle_or_cap = true;
                    break;
                }
                *remaining_edges -= 1;

                if let Some(parent_path) = resolve_extends_path(&config_dir, boundary, parent_spec)
                {
                    if visiting.contains(&parent_path)
                        || (*remaining_loads == 0 && !cache.contains_key(&parent_path))
                    {
                        hit_cycle_or_cap = true;
                        continue;
                    }
                    if let Some((parent_raw, child_hit_cycle)) = load_tsconfig_raw(
                        parent_path,
                        boundary,
                        depth + 1,
                        visiting,
                        cache,
                        remaining_loads,
                        remaining_edges,
                    ) {
                        hit_cycle_or_cap |= child_hit_cycle;
                        if let Some(base_url) = &parent_raw.base_url {
                            merged.base_url = Some(Rc::clone(base_url));
                        }
                        if let Some(paths) = &parent_raw.paths {
                            merged.paths = Some(Rc::clone(paths));
                        }
                    }
                }
            }
        }

        if let Some(compiler_options) = doc.get("compilerOptions").and_then(|v| v.as_object()) {
            if let Some(base) = compiler_options.get("baseUrl").and_then(|v| v.as_str()) {
                merged.base_url = Some(Rc::new((base.to_owned(), config_dir.clone())));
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
                merged.paths = Some(Rc::new((entries, config_dir)));
            }
        }

        Some(Rc::new(merged))
    })();

    visiting.remove(&canonical);
    if !hit_cycle_or_cap {
        cache.insert(canonical, result.clone());
    }
    result.map(|merged| (merged, hit_cycle_or_cap))
}

fn finalize_tsconfig(
    project_canonical: &Path,
    root_config_dir: &Path,
    raw: &RawTsconfigMerge,
) -> ResolvedTsconfigPaths {
    let has_declared_base_url = raw.base_url.is_some();
    let resolved_base_abs: Option<PathBuf> =
        raw.base_url.as_deref().and_then(|(raw_base, decl)| {
            resolve_config_dir_or_relative(root_config_dir, decl, raw_base)
        });

    let base_url_rel = resolved_base_abs.as_deref().and_then(|abs| {
        let rel = pathdiff::diff_paths(abs, project_canonical)?;
        normalize_relative_path(&rel.to_string_lossy().replace('\\', "/"))
    });
    let base_url_invalid = has_declared_base_url && base_url_rel.is_none();

    let mut paths = Vec::new();
    if let Some((entries, paths_decl_dir)) = raw.paths.as_deref() {
        // When `baseUrl` was explicitly declared but invalid (e.g. absolute),
        // non-`${configDir}` targets must be rejected rather than silently
        // falling back to `paths_decl_dir`.
        let default_base: Option<&Path> = if has_declared_base_url {
            resolved_base_abs.as_deref()
        } else {
            Some(paths_decl_dir.as_path())
        };
        for (key, targets) in entries {
            let rebased: Vec<Option<String>> = targets
                .iter()
                .map(|target| {
                    rebase_target_pattern(project_canonical, root_config_dir, default_base, target)
                })
                .collect();
            if !rebased.is_empty() {
                paths.push((key.clone(), rebased));
            }
        }
    }

    ResolvedTsconfigPaths {
        base_url: base_url_rel,
        base_url_invalid,
        paths,
    }
}

fn resolve_config_dir_or_relative(
    root_config_dir: &Path,
    declaring_dir: &Path,
    raw: &str,
) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return None;
    }
    if trimmed.is_empty() {
        return Some(declaring_dir.to_path_buf());
    }
    if let Some(rest) = strip_config_dir_token(trimmed) {
        return join_normalized_abs(root_config_dir, rest);
    }
    if Path::new(trimmed).is_absolute()
        || trimmed.starts_with('/')
        || lpm_source_config::starts_with_drive(trimmed)
    {
        return None;
    }
    join_normalized_abs(declaring_dir, trimmed)
}

fn strip_config_dir_token(raw: &str) -> Option<&str> {
    if raw == "${configDir}" {
        return Some("");
    }
    raw.strip_prefix("${configDir}/")
}

fn join_normalized_abs(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn format_rebased_relative(rel_dir: &Path, suffix: &str) -> String {
    let rendered = rel_dir.to_string_lossy().replace('\\', "/");
    let dir_clean = rendered.trim_end_matches('/');
    if dir_clean.is_empty() || dir_clean == "." {
        if suffix.is_empty() {
            ".".to_string()
        } else {
            format!("./{suffix}")
        }
    } else if suffix.is_empty() {
        if dir_clean.starts_with("./") || dir_clean.starts_with("../") || dir_clean == ".." {
            dir_clean.to_string()
        } else {
            format!("./{dir_clean}")
        }
    } else if dir_clean.starts_with("./") || dir_clean.starts_with("../") || dir_clean == ".." {
        format!("{dir_clean}/{suffix}")
    } else {
        format!("./{dir_clean}/{suffix}")
    }
}

fn rebase_target_pattern(
    project_canonical: &Path,
    root_config_dir: &Path,
    default_base: Option<&Path>,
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
        (default_base?, raw_pattern)
    };

    if let Some((before_star, after_star)) = rel_pattern.split_once('*') {
        if let Some(slash_idx) = before_star.rfind('/') {
            let dir_prefix = &before_star[..=slash_idx];
            let tail = &before_star[slash_idx + 1..];
            let resolved_abs = join_normalized_abs(base_dir, dir_prefix)?;
            let rel_dir = pathdiff::diff_paths(&resolved_abs, project_canonical)?;
            let star_part = format!("{tail}*{after_star}");
            return Some(format_rebased_relative(&rel_dir, &star_part));
        }
        if base_dir == project_canonical {
            return Some(rel_pattern.to_string());
        }
        let rel_dir = pathdiff::diff_paths(base_dir, project_canonical)?;
        return Some(format_rebased_relative(&rel_dir, rel_pattern));
    }

    let resolved_abs = join_normalized_abs(base_dir, rel_pattern)?;
    let rel_path = pathdiff::diff_paths(&resolved_abs, project_canonical)?;
    Some(format_rebased_relative(&rel_path, ""))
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
    resolve_alias_to_project_path_with_dir_check(project_dir, alias, tsconfig, |path| path.is_dir())
}

pub(crate) fn resolve_alias_to_project_path_with_dir_check(
    project_dir: &Path,
    alias: &str,
    tsconfig: Option<&ResolvedTsconfigPaths>,
    dir_exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let alias = alias.trim().trim_end_matches('/');
    if alias.is_empty() {
        return None;
    }

    if let Some(tsconfig) = tsconfig {
        match match_tsconfig_alias(alias, tsconfig, true) {
            TsconfigAliasMatch::Safe(resolved) => return sanitize_project_relative(resolved),
            TsconfigAliasMatch::Unsafe => return None,
            TsconfigAliasMatch::NoMatch => {}
        }
    }

    if let Some(rest) = alias
        .strip_prefix("@/")
        .or_else(|| alias.strip_prefix("~/"))
    {
        let rel = normalize_relative_path(rest)?;
        let base =
            if dir_exists(&project_dir.join("src")) && rest != "src" && !rest.starts_with("src/") {
                PathBuf::from("src").join(rel)
            } else {
                rel
            };
        return sanitize_project_relative(base);
    }

    if !alias.starts_with('@') && !alias.starts_with('#') && !alias.starts_with('~') {
        if tsconfig.is_some_and(|t| t.base_url_invalid) {
            return None;
        }
        if let Some(base_url) = tsconfig.and_then(|t| t.base_url.as_deref()) {
            let rel = normalize_relative_path(alias)?;
            return sanitize_project_relative(base_url.join(rel));
        }
        let rel = normalize_relative_path(alias)?;
        return sanitize_project_relative(rel);
    }

    None
}

/// Returns `true` when `alias` resolves directly to `expected_path` in
/// `tsconfig` under strict TypeScript matching (without bare-prefix wildcard
/// stripping or the conventional `@/` / `~/` fallback). When `tsconfig` is
/// absent or declares neither `paths` nor `baseUrl`, returns `true`.
pub(crate) fn alias_resolves_in_tsconfig(
    alias: &str,
    expected_path: &Path,
    tsconfig: Option<&ResolvedTsconfigPaths>,
) -> bool {
    let clean = alias.trim().trim_end_matches('/');
    if clean.is_empty() {
        return false;
    }
    let Some(tsconfig) = tsconfig else {
        return true;
    };
    if tsconfig.paths.is_empty() && tsconfig.base_url.is_none() && !tsconfig.base_url_invalid {
        return true;
    }
    match match_tsconfig_alias(clean, tsconfig, false) {
        TsconfigAliasMatch::Safe(resolved) => {
            sanitize_project_relative(resolved).as_deref() == Some(expected_path)
        }
        TsconfigAliasMatch::Unsafe => false,
        TsconfigAliasMatch::NoMatch => {
            if !clean.starts_with('@')
                && !clean.starts_with('#')
                && !clean.starts_with('~')
                && !tsconfig.base_url_invalid
                && let Some(base_url) = tsconfig.base_url.as_deref()
                && let Some(rel) = normalize_relative_path(clean)
            {
                return sanitize_project_relative(base_url.join(rel)).as_deref()
                    == Some(expected_path);
            }
            false
        }
    }
}

fn path_to_forward_slashes(path: &Path) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(segment) => {
                let s = segment.to_str()?;
                for piece in s.split(['/', '\\']) {
                    if piece == ".." {
                        return None;
                    }
                    if !piece.is_empty() && piece != "." {
                        parts.push(piece);
                    }
                }
            }
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

/// Whether `resolved` refers to the same JS/TS module as `expected` (exact
/// match, source extension suffix, or `/index.<ext>` barrel), normalized
/// across `/` and `\` path separators.
fn target_matches_module(resolved: &Path, expected: &Path) -> bool {
    let Some(res_str) = path_to_forward_slashes(resolved) else {
        return false;
    };
    let Some(exp_str) = path_to_forward_slashes(expected) else {
        return false;
    };
    if res_str == exp_str {
        return true;
    }
    let Some(rest) = res_str.strip_prefix(&exp_str) else {
        return false;
    };
    const EXTS: &[&str] = &[".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"];
    if EXTS.contains(&rest) || rest == "/index" {
        return true;
    }
    if let Some(after_index) = rest.strip_prefix("/index") {
        return EXTS.contains(&after_index);
    }
    false
}

/// Returns `true` when `dir_alias` can resolve child specifiers
/// (`<dir_alias>/<child>`) to `<expected_dir>/<child>` in O(N) over
/// `tsconfig.paths` without being shadowed by a conflicting higher-precedence
/// mapping. Harmless exact barrel/extension mappings pointing to the same
/// module under `expected_dir` are allowed; wildcard rules require exact
/// path-preserving mapping.
pub(crate) fn alias_supports_child_paths(
    dir_alias: &str,
    expected_dir: &Path,
    tsconfig: Option<&ResolvedTsconfigPaths>,
) -> bool {
    let clean = dir_alias.trim().trim_end_matches('/');
    if clean.is_empty() {
        return false;
    }
    let Some(tsconfig) = tsconfig else {
        return true;
    };
    if tsconfig.paths.is_empty() && tsconfig.base_url.is_none() && !tsconfig.base_url_invalid {
        return true;
    }
    let prefix_slash = format!("{clean}/");
    let expected_child = expected_dir.join("__lpm_probe__");
    let Some(expected_child_norm) = path_to_forward_slashes(&expected_child) else {
        return false;
    };

    // Select the base wildcard strictly from suffix-free patterns (`prefix*`
    // where `prefix_slash` starts with `prefix`) so specialized rules like
    // `@/components/_*` or `@/*_` cannot hijack the base match.
    let mut best_base: Option<(usize, usize, Option<PathBuf>)> = None;
    for (idx, (pattern, targets)) in tsconfig.paths.iter().enumerate() {
        let Some(first_target_slot) = targets.first() else {
            continue;
        };
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if !suffix.is_empty() || prefix.is_empty() {
            continue;
        }
        let Some(overlap) = prefix_slash.strip_prefix(prefix) else {
            continue;
        };
        let score = prefix.len();
        if best_base
            .as_ref()
            .is_none_or(|(_, best_score, _)| score > *best_score)
        {
            let matched = format!("{overlap}__lpm_probe__");
            let norm = first_target_slot
                .as_deref()
                .and_then(|first_target| {
                    let replaced = first_target.replacen('*', &matched, 1);
                    normalize_relative_path(&replaced)
                })
                .and_then(sanitize_project_relative);
            best_base = Some((idx, score, norm));
        }
    }

    let base_rank = match best_base {
        Some((idx, score, Some(resolved))) => {
            if path_to_forward_slashes(&resolved).as_deref() != Some(expected_child_norm.as_str()) {
                return false;
            }
            Some((idx, score))
        }
        Some((_, _, None)) => return false,
        None => {
            let probe = format!("{prefix_slash}__lpm_probe__");
            if !clean.starts_with('@')
                && !clean.starts_with('#')
                && !clean.starts_with('~')
                && !tsconfig.base_url_invalid
                && let Some(base_url) = tsconfig.base_url.as_deref()
                && let Some(rel) = normalize_relative_path(&probe)
                && let Some(resolved) = sanitize_project_relative(base_url.join(rel))
                && path_to_forward_slashes(&resolved).as_deref()
                    == Some(expected_child_norm.as_str())
            {
                None
            } else {
                return false;
            }
        }
    };

    for (idx, (pattern, targets)) in tsconfig.paths.iter().enumerate() {
        let Some(first_target_slot) = targets.first() else {
            continue;
        };
        if !pattern.contains('*') {
            let Some(rest) = pattern.strip_prefix(&prefix_slash) else {
                continue;
            };
            let Some(target_path) = first_target_slot
                .as_deref()
                .and_then(normalize_relative_path)
                .and_then(sanitize_project_relative)
            else {
                return false;
            };
            let trimmed_rest = rest.trim_end_matches('/');
            let expected_target = if trimmed_rest.is_empty() {
                expected_dir.to_path_buf()
            } else {
                expected_dir.join(trimmed_rest)
            };
            if !target_matches_module(&target_path, &expected_target) {
                return false;
            }
            continue;
        }
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if suffix.contains('*') || (prefix.is_empty() && suffix.is_empty()) {
            continue;
        }
        let outranks = match base_rank {
            Some((base_idx, base_prefix_len)) => {
                idx != base_idx
                    && (prefix.len() > base_prefix_len
                        || (prefix.len() == base_prefix_len && idx < base_idx))
            }
            None => true,
        };
        if !outranks {
            continue;
        }
        let (matched, expected_sample) =
            if let Some(after_slash) = prefix.strip_prefix(&prefix_slash) {
                (
                    "__lpm_probe__".to_string(),
                    expected_dir.join(format!("{after_slash}__lpm_probe__{suffix}")),
                )
            } else if let Some(overlap) = prefix_slash.strip_prefix(prefix) {
                (
                    format!("{overlap}__lpm_probe__"),
                    expected_dir.join(format!("__lpm_probe__{suffix}")),
                )
            } else {
                continue;
            };
        let Some(target_path) = first_target_slot
            .as_deref()
            .and_then(|first_target| {
                let replaced = first_target.replacen('*', &matched, 1);
                normalize_relative_path(&replaced)
            })
            .and_then(sanitize_project_relative)
        else {
            return false;
        };
        if !matches!(
            (
                path_to_forward_slashes(&target_path),
                path_to_forward_slashes(&expected_sample),
            ),
            (Some(actual), Some(expected)) if actual == expected
        ) {
            return false;
        }
    }
    true
}

fn match_tsconfig_alias(
    alias: &str,
    tsconfig: &ResolvedTsconfigPaths,
    allow_bare_prefix: bool,
) -> TsconfigAliasMatch {
    // Exact match wins; otherwise TypeScript ranks wildcard patterns by longest
    // literal prefix (preserving declaration order on ties) and skips bare `*`.
    let mut best_wildcard: Option<(usize, Option<PathBuf>)> = None;

    for (pattern, targets) in &tsconfig.paths {
        let Some(first_target_slot) = targets.first() else {
            continue;
        };
        if !pattern.contains('*') {
            if pattern == alias {
                return match first_target_slot
                    .as_deref()
                    .and_then(normalize_relative_path)
                {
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
        } else if allow_bare_prefix && suffix.is_empty() && prefix.strip_suffix('/') == Some(alias)
        {
            Some("")
        } else {
            None
        };

        if let Some(matched) = matched {
            let norm = first_target_slot.as_deref().and_then(|first_target| {
                let replaced = first_target.replacen('*', matched, 1);
                normalize_relative_path(&replaced)
            });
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

pub(crate) fn normalize_relative_path(raw: &str) -> Option<PathBuf> {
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
    // Inspect `PathBuf` components directly rather than stringifying with a
    // backslash check so native `\` separators on Windows are accepted.
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(seg) => {
                if seg
                    .to_str()
                    .is_some_and(lpm_source_config::starts_with_drive)
                {
                    return None;
                }
                normalized.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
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
    resolve_slot_dir_with_tsconfig_and_dir_check(
        project_dir,
        slot,
        lpm_toml_paths,
        components_json,
        tsconfig,
        framework,
        fallback_target_dir,
        |path| path.is_dir(),
    )
}

/// Like [`resolve_slot_dir_with_tsconfig`], accepting a custom directory
/// existence check so dry-run previews can observe virtual directories planned
/// by earlier targets in the same batch.
#[expect(
    clippy::too_many_arguments,
    reason = "slot directory resolution carries explicit project, config, tsconfig, framework, fallback, and dir-check inputs"
)]
pub(crate) fn resolve_slot_dir_with_tsconfig_and_dir_check(
    project_dir: &Path,
    slot: DestinationSlot,
    lpm_toml_paths: Option<&AddPathsProjectConfig>,
    components_json: Option<&ComponentsJson>,
    tsconfig: Option<&ResolvedTsconfigPaths>,
    framework: &str,
    fallback_target_dir: &Path,
    dir_exists: impl Fn(&Path) -> bool,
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
                let css_path = normalize_relative_path(css_file);
                if let Some(parent) = css_path
                    .as_deref()
                    .and_then(Path::parent)
                    .filter(|p| !p.as_os_str().is_empty())
                    .and_then(|p| sanitize_project_relative(p.to_path_buf()))
                {
                    return project_dir.join(parent);
                }
            }
        } else if let Some(alias) = cj.aliases.alias_for_slot(slot) {
            if let Some(resolved) = resolve_alias_to_project_path_with_dir_check(
                project_dir,
                alias,
                tsconfig,
                &dir_exists,
            ) {
                // `aliases.utils` conventionally names a file (e.g. `@/lib/utils`);
                // when the resolved path is not an existing directory and has a
                // parent directory, map `DestinationSlot::Utils` to that parent.
                if slot == DestinationSlot::Utils
                    && !dir_exists(&project_dir.join(&resolved))
                    && let Some(parent) = resolved.parent().filter(|p| !p.as_os_str().is_empty())
                {
                    return project_dir.join(parent);
                }
                return project_dir.join(resolved);
            }
        } else if slot == DestinationSlot::Ui
            && let Some(components_alias) = cj.aliases.components.as_deref()
            && let Some(resolved) = resolve_alias_to_project_path_with_dir_check(
                project_dir,
                components_alias,
                tsconfig,
                &dir_exists,
            )
        {
            return project_dir.join(resolved).join("ui");
        }
    }

    if slot == DestinationSlot::Components {
        return fallback_target_dir.to_path_buf();
    }

    if let Some(default_rel) = default_slot_relative_dir(project_dir, slot, framework, &dir_exists)
    {
        return project_dir.join(default_rel);
    }

    fallback_target_dir.to_path_buf()
}

fn default_slot_relative_dir(
    project_dir: &Path,
    slot: DestinationSlot,
    framework: &str,
    dir_exists: &impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let base_prefix =
        super::project::detect_source_root_with_dir_check(project_dir, framework, dir_exists)
            .unwrap_or("");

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
        .map_or_else(|| format!("{lib_prefix}utils"), str::to_owned);
    rules.push(("@/lib/utils".to_string(), utils_target));
    rules.push(("@/components/ui/".to_string(), ui_prefix));
    rules.push(("@/components/".to_string(), components_prefix));
    rules.push(("@/lib/".to_string(), lib_prefix));
    rules.push(("@/hooks/".to_string(), hooks_prefix));

    rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    rules.dedup_by(|a, b| a.0 == b.0);
    rules
}

pub(crate) fn normalize_dir_alias(alias: &str) -> Option<String> {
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
            base_url_invalid: false,
            paths: vec![
                ("@/*".to_string(), vec![Some("../outside/*".to_string())]),
                (
                    "@components/*".to_string(),
                    vec![Some("./src/components/*".to_string())],
                ),
                (
                    "@/*/components".to_string(),
                    vec![Some("./wrong/*".to_string())],
                ),
                ("@/ui/*".to_string(), vec![Some("./right/*".to_string())]),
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
    fn tsconfig_monorepo_root_extends_resolves_member_subpath_and_buyer_alias() {
        let workspace = tempfile::tempdir().unwrap();
        let member = workspace.path().join("apps/web");
        std::fs::create_dir_all(member.join("src/components")).unwrap();
        std::fs::write(
            workspace.path().join("tsconfig.base.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": {
                        "@web/*": ["apps/web/src/*"],
                        "@other/*": ["apps/other/src/*"]
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            member.join("tsconfig.json"),
            r#"{"extends":"../../tsconfig.base.json"}"#,
        )
        .unwrap();

        let resolved =
            load_tsconfig_paths(&member, Some(workspace.path())).expect("monorepo tsconfig loads");
        assert_eq!(
            resolve_alias_to_project_path(&member, "@web/ui", Some(&resolved)),
            Some(PathBuf::from("src/ui"))
        );
        // Paths pointing to a sibling app outside the current member stay rejected.
        assert!(resolve_alias_to_project_path(&member, "@other/ui", Some(&resolved)).is_none());
        assert_eq!(
            super::super::project::detect_buyer_alias_with_tsconfig(
                &member,
                &member.join("src/components"),
                &resolved
            )
            .as_deref(),
            Some("@web/components/")
        );
    }

    #[test]
    fn tsconfig_rejected_targets_and_invalid_base_url_block_fallback_promotion_and_shadowing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src/components")).unwrap();

        // Single absolute target: must NOT fall back to `@/` -> `src/`.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["/tmp/outside/*"]}}}"#,
        )
        .unwrap();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("unsafe entry retained");
        assert!(resolve_alias_to_project_path(dir.path(), "@/ui", Some(&resolved)).is_none());

        // Rejected first target must NOT promote the second target.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["/tmp/outside/*","./src/*"]}}}"#,
        )
        .unwrap();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("loaded");
        assert!(resolve_alias_to_project_path(dir.path(), "@/ui", Some(&resolved)).is_none());

        // Rejected shadowing key must still block buyer alias detection for the parent key.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"],"@/components/*":["/tmp/outside/*"]}}}"#,
        )
        .unwrap();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("loaded");
        assert!(
            super::super::project::detect_buyer_alias_with_tsconfig(
                dir.path(),
                &dir.path().join("src/components"),
                &resolved
            )
            .is_none()
        );

        // Invalid absolute `baseUrl` must invalidate non-${configDir} paths instead of falling back.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"/tmp/outside","paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("loaded");
        assert!(resolve_alias_to_project_path(dir.path(), "@/ui", Some(&resolved)).is_none());

        // Escaping relative `baseUrl` must prevent bare-alias fallback to project root.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"../outside"}}"#,
        )
        .unwrap();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("loaded");
        assert!(resolve_alias_to_project_path(dir.path(), "utils/cn", Some(&resolved)).is_none());
    }

    #[test]
    fn tsconfig_diamond_extends_dag_is_memoized_and_fast() {
        let dir = tempfile::tempdir().unwrap();
        let depth = 12;
        for i in 0..depth {
            let next = format!("./t{}.json", i + 1);
            let parents = vec![next; 8];
            let name = if i == 0 {
                "tsconfig.json".to_string()
            } else {
                format!("t{i}.json")
            };
            std::fs::write(
                dir.path().join(name),
                serde_json::json!({ "extends": parents }).to_string(),
            )
            .unwrap();
        }
        std::fs::write(
            dir.path().join(format!("t{depth}.json")),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();

        let started = std::time::Instant::now();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("memoized diamond resolves");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/ui", Some(&resolved)),
            Some(PathBuf::from("src/ui"))
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "diamond extends DAG should resolve in O(V+E), took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn tsconfig_depth_truncated_branch_does_not_poison_shallower_extends_cache() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("base.json"),
            r#"{"compilerOptions":{"paths":{"@custom/*":["./src/custom/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("shared.json"),
            r#"{"extends":"./base.json"}"#,
        )
        .unwrap();
        for i in 1..14 {
            std::fs::write(
                dir.path().join(format!("c{i}.json")),
                format!(r#"{{"extends":"./c{}.json"}}"#, i + 1),
            )
            .unwrap();
        }
        std::fs::write(
            dir.path().join("c14.json"),
            r#"{"extends":"./shared.json"}"#,
        )
        .unwrap();
        // `c1.json` reaches `shared.json` at depth 15 (truncating `base.json` at depth 16);
        // the second entry reaches `shared.json` at depth 1 and must still resolve `base.json`.
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"extends":["./c1.json","./shared.json"]}"#,
        )
        .unwrap();

        let resolved =
            load_tsconfig_paths(dir.path(), None).expect("shallow shared extends must resolve");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@custom/ui", Some(&resolved)),
            Some(PathBuf::from("src/custom/ui"))
        );
    }

    #[test]
    fn tsconfig_repeated_extends_entries_are_deduplicated_and_empty_base_url_uses_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let mut big_paths = serde_json::Map::new();
        big_paths.insert("@/*".to_string(), serde_json::json!(["./app/*"]));
        for i in 0..2_000 {
            big_paths.insert(format!("@p{i}/*"), serde_json::json!([format!("./p{i}/*")]));
        }
        std::fs::write(
            dir.path().join("base.json"),
            serde_json::json!({
                "compilerOptions": {
                    "baseUrl": "",
                    "paths": big_paths
                }
            })
            .to_string(),
        )
        .unwrap();
        let repeated: Vec<&str> = vec!["./base.json"; 2_000];
        std::fs::write(
            dir.path().join("tsconfig.json"),
            serde_json::json!({ "extends": repeated }).to_string(),
        )
        .unwrap();

        let started = std::time::Instant::now();
        let resolved = load_tsconfig_paths(dir.path(), None).expect("resolved");
        assert_eq!(
            resolve_alias_to_project_path(dir.path(), "@/blocks", Some(&resolved)),
            Some(PathBuf::from("app/blocks"))
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "repeated extends entries should deduplicate quickly, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn components_json_lenient_loader_keeps_valid_aliases_and_blank_ui_falls_back_to_components() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"~/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("components.json"),
            r#"{"aliases":{"components":"~/blocks","ui":5,"lib":"~/shared"}}"#,
        )
        .unwrap();

        let (cj, warning) = load_components_json_for_paths(dir.path());
        let cj = cj.expect("valid aliases kept despite malformed ui");
        assert!(
            warning.as_deref().is_some_and(|w| w.contains("aliases.ui")),
            "expected warning naming malformed field, got {warning:?}"
        );
        assert_eq!(cj.aliases.components.as_deref(), Some("~/blocks"));
        assert_eq!(cj.aliases.lib.as_deref(), Some("~/shared"));

        let tsconfig = load_tsconfig_paths(dir.path(), None);
        let fallback = dir.path().join("components");
        assert_eq!(
            resolve_slot_dir_with_tsconfig(
                dir.path(),
                DestinationSlot::Components,
                None,
                Some(&cj),
                tsconfig.as_ref(),
                "vite",
                &fallback
            ),
            dir.path().join("src/blocks")
        );

        // Blank `aliases.ui` falls back to `aliases.components + "/ui"`.
        let blank_ui_cj = ComponentsJson {
            aliases: ComponentsAliases {
                components: Some("~/blocks".to_string()),
                ui: Some("   ".to_string()),
                lib: Some("~/shared".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            resolve_slot_dir_with_tsconfig(
                dir.path(),
                DestinationSlot::Ui,
                None,
                Some(&blank_ui_cj),
                tsconfig.as_ref(),
                "vite",
                &fallback
            ),
            dir.path().join("src/blocks/ui")
        );
        // Unset `aliases.utils` defaults from `lib_prefix`, not hardcoded `@/lib/utils`.
        let rules = build_shadcn_alias_rewrites(&blank_ui_cj);
        assert!(
            rules
                .iter()
                .any(|(f, t)| f == "@/lib/utils" && t == "~/shared/utils"),
            "{rules:?}"
        );
        // Multi-component PathBuf passes `sanitize_project_relative` on every OS.
        assert_eq!(
            sanitize_project_relative(PathBuf::from("src").join("components").join("ui")),
            Some(PathBuf::from("src").join("components").join("ui"))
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

    #[test]
    fn alias_tsconfig_verification_rejects_bare_wildcards_and_shadowing_while_allowing_same_module_barrels()
     {
        let ts = |paths: &[(&str, &str)]| ResolvedTsconfigPaths {
            base_url: None,
            base_url_invalid: false,
            paths: paths
                .iter()
                .map(|(k, v)| ((*k).to_string(), vec![Some((*v).to_string())]))
                .collect(),
        };

        // Bare `#util` must NOT resolve under `#util/*` (only `#util/*` children resolve).
        let util_wild = ts(&[("#util/*", "./src/utility/*")]);
        assert!(!alias_resolves_in_tsconfig(
            "#util",
            Path::new("src/utility"),
            Some(&util_wild)
        ));
        assert!(alias_supports_child_paths(
            "#util",
            Path::new("src/utility"),
            Some(&util_wild)
        ));

        // Harmless exact barrel/extension mappings do NOT shadow `@/components` or `@/lib`.
        let harmless = ts(&[
            ("@/*", "./src/*"),
            ("@/components/ui", "./src/components/ui/index.ts"),
            ("@/lib/utils", "./src/lib/utils.ts"),
        ]);
        assert!(alias_supports_child_paths(
            "@/components",
            Path::new("src/components"),
            Some(&harmless)
        ));
        assert!(alias_supports_child_paths(
            "@/lib",
            Path::new("src/lib"),
            Some(&harmless)
        ));

        // Conflicting exact, shorter-prefix wildcard, suffix-wildcard, fixed-extension/barrel wildcard,
        // and underscore-prefixed probe-hijack rules DO shadow.
        for conflicting in [
            ts(&[("@/*", "./src/*"), ("@/components/card", "./src/old-card")]),
            ts(&[("@/*", "./src/*"), ("@/comp*/card", "./another/*")]),
            ts(&[("@/*.css", "./styles/*.css"), ("@/*", "./src/*")]),
            ts(&[
                ("@/*", "./src/*"),
                ("@/components/ui/*", "./src/components/ui/*/index.ts"),
            ]),
            ts(&[
                ("@/*", "./src/*"),
                ("@/components/ui/*", "./src/components/ui/*.ts"),
            ]),
            ts(&[
                ("@/*", "./src/*"),
                ("@/components/_*", "./src/components/_*"),
                ("@/components/c*", "./legacy/c*"),
            ]),
            ts(&[("@/*_", "./src/*_"), ("@/*", "./other/*")]),
        ] {
            assert!(
                !alias_supports_child_paths(
                    "@/components",
                    Path::new("src/components"),
                    Some(&conflicting)
                ),
                "expected shadowing to be rejected for {:?}",
                conflicting.paths
            );
        }
    }
}
