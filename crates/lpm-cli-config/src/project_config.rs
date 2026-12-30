//! Typed schema, strict validation, and loader for repository-level `lpm.toml`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use lpm_common::LpmError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const LPM_TOML_SCHEMA_URL: &str = "https://cli.lpm.dev/schemas/lpm.toml.json";

const MAX_TYPO_MATCH_KEY_LEN: usize = 64;
const MAX_ECHOED_KEY_LEN: usize = 64;

const TOP_LEVEL_KEYS: &[&str] = &[
    "$schema",
    "save-prefix",
    "save-exact",
    "prefer-offline",
    "resolution-mode",
    "package-import-method",
    "pm-on-fail",
    "add",
    "workspace",
    "sandbox",
    "tidy",
    "policy",
];

const ADD_KEYS: &[&str] = &["paths"];

const ADD_PATHS_KEYS: &[&str] = &[
    "ui",
    "components",
    "hooks",
    "lib",
    "utils",
    "styles",
    "root",
];

const WORKSPACE_KEYS: &[&str] = &[
    "concurrency",
    "changed-files-ignore-pattern",
    "test-pattern",
    "rules",
    "boundaries",
];

const WORKSPACE_RULES_KEYS: &[&str] = &["singletons", "no-circular-workspace-deps"];

const WORKSPACE_BOUNDARY_KEYS: &[&str] = &["from", "deny"];

const SANDBOX_KEYS: &[&str] = &["mode", "allow-degraded"];

const TIDY_KEYS: &[&str] = &["ignore-unused", "ignore-phantom", "ignore-paths"];

const POLICY_KEYS: &[&str] = &["typosquat"];

const POLICY_TYPOSQUAT_KEYS: &[&str] = &["allow"];

const POLICY_TYPOSQUAT_ALLOW_KEYS: &[&str] = &["package", "reason", "similar-to", "similar_to"];

/// Repository-level LPM CLI defaults and policy (`lpm.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProjectConfig {
    /// Optional JSON Schema URI for editor validation.
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Default version range prefix written by `lpm install <pkg>` (`"^"`, `"~"`, or `""`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_prefix: Option<SavePrefixSetting>,
    /// Save exact versions instead of a range prefix when adding dependencies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_exact: Option<BoolOrString>,
    /// Prefer cached registry metadata before revalidating over the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_offline: Option<PreferOfflineBoolOrString>,
    /// Default dependency resolution strategy (`"highest"` or `"lowest-direct"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_mode: Option<ResolutionModeSetting>,
    /// How LPM materializes store files into `node_modules` (`"auto"`, `"hardlink"`, `"clone"`, or `"copy"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_import_method: Option<PackageImportMethodSetting>,
    /// Action when `packageManager` or `devEngines.packageManager` names another package manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pm_on_fail: Option<ProjectPmOnFailSetting>,
    /// Destination directory overrides for `lpm add`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add: Option<AddProjectConfig>,
    /// Workspace execution and filtering defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceProjectConfig>,
    /// Lifecycle-script sandbox posture for this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxProjectConfig>,
    /// Ignore patterns for `lpm tidy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tidy: Option<TidyProjectConfig>,
    /// Repository-scoped policy exceptions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyProjectConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub enum SavePrefixSetting {
    #[serde(rename = "^")]
    Caret,
    #[serde(rename = "~")]
    Tilde,
    #[serde(rename = "")]
    Exact,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolutionModeSetting {
    Highest,
    LowestDirect,
}

impl<'de> Deserialize<'de> for ResolutionModeSetting {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("highest") {
            Ok(Self::Highest)
        } else if trimmed.eq_ignore_ascii_case("lowest-direct") {
            Ok(Self::LowestDirect)
        } else {
            Err(serde::de::Error::unknown_variant(
                trimmed,
                &["highest", "lowest-direct"],
            ))
        }
    }
}

impl JsonSchema for ResolutionModeSetting {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ResolutionModeSetting")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^\\s*([Hh][Ii][Gg][Hh][Ee][Ss][Tt]|[Ll][Oo][Ww][Ee][Ss][Tt]-[Dd][Ii][Rr][Ee][Cc][Tt])\\s*$",
            "examples": ["highest", "lowest-direct"]
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageImportMethodSetting {
    Auto,
    Hardlink,
    Clone,
    Copy,
}

impl PackageImportMethodSetting {
    pub const fn to_method(self) -> lpm_common::PackageImportMethod {
        match self {
            Self::Auto => lpm_common::PackageImportMethod::Auto,
            Self::Hardlink => lpm_common::PackageImportMethod::Hardlink,
            Self::Clone => lpm_common::PackageImportMethod::Clone,
            Self::Copy => lpm_common::PackageImportMethod::Copy,
        }
    }
}

impl<'de> Deserialize<'de> for PackageImportMethodSetting {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        match lpm_common::PackageImportMethod::parse(trimmed) {
            Some(lpm_common::PackageImportMethod::Auto) => Ok(Self::Auto),
            Some(lpm_common::PackageImportMethod::Hardlink) => Ok(Self::Hardlink),
            Some(lpm_common::PackageImportMethod::Clone) => Ok(Self::Clone),
            Some(lpm_common::PackageImportMethod::Copy) => Ok(Self::Copy),
            None => Err(serde::de::Error::unknown_variant(
                trimmed,
                lpm_common::PACKAGE_IMPORT_METHOD_VALUES,
            )),
        }
    }
}

impl JsonSchema for PackageImportMethodSetting {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("PackageImportMethodSetting")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^\\s*([Aa][Uu][Tt][Oo]|[Hh][Aa][Rr][Dd][Ll][Ii][Nn][Kk]|[Cc][Ll][Oo][Nn][Ee]|[Cc][Oo][Pp][Yy])\\s*$",
            "examples": ["auto", "hardlink", "clone", "copy"]
        })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectPmOnFailSetting {
    Ignore,
    Warn,
    Error,
}

impl<'de> Deserialize<'de> for ProjectPmOnFailSetting {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("ignore") {
            Ok(Self::Ignore)
        } else if trimmed.eq_ignore_ascii_case("warn") {
            Ok(Self::Warn)
        } else if trimmed.eq_ignore_ascii_case("error") {
            Ok(Self::Error)
        } else {
            Err(serde::de::Error::unknown_variant(
                trimmed,
                &["ignore", "warn", "error"],
            ))
        }
    }
}

impl JsonSchema for ProjectPmOnFailSetting {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ProjectPmOnFailSetting")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^\\s*([Ii][Gg][Nn][Oo][Rr][Ee]|[Ww][Aa][Rr][Nn]|[Ee][Rr][Rr][Oo][Rr])\\s*$",
            "examples": ["ignore", "warn", "error"]
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PreferOfflineBoolOrString {
    Bool(bool),
    String(String),
}

impl JsonSchema for PreferOfflineBoolOrString {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("PreferOfflineBoolOrString")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "boolean" },
                {
                    "type": "string",
                    "pattern": "^\\s*([Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]|1|0|[Yy][Ee][Ss]|[Nn][Oo]|[Oo][Nn]|[Oo][Ff][Ff]|[Ee][Nn][Aa][Bb][Ll][Ee][Dd]|[Dd][Ii][Ss][Aa][Bb][Ll][Ee][Dd])\\s*$"
                }
            ]
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BoolOrString {
    Bool(bool),
    String(String),
}

impl JsonSchema for BoolOrString {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("BoolOrString")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "boolean" },
                { "type": "string", "enum": ["true", "false", "1", "0", "yes", "no"] }
            ]
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PositiveIntOrString {
    Integer(std::num::NonZeroUsize),
    String(String),
}

impl JsonSchema for PositiveIntOrString {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("PositiveIntOrString")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "integer", "minimum": 1 },
                { "type": "string", "pattern": "^0*[1-9][0-9]*$" }
            ]
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum StringOrStrings {
    Single(String),
    Multiple(Vec<String>),
}

/// `[add]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AddProjectConfig {
    /// Per-slot project-relative destination directories for `lpm add`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<AddPathsProjectConfig>,
}

/// `[add.paths]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AddPathsProjectConfig {
    /// Destination directory for the `ui` slot (e.g. `"src/components/ui"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<String>,
    /// Destination directory for the `components` slot (e.g. `"src/components"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<String>,
    /// Destination directory for the `hooks` slot (e.g. `"src/hooks"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<String>,
    /// Destination directory for the `lib` slot (e.g. `"src/lib"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lib: Option<String>,
    /// Destination directory for the `utils` slot (e.g. `"src/lib"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utils: Option<String>,
    /// Destination directory for the `styles` slot (e.g. `"src/styles"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub styles: Option<String>,
    /// Destination directory for the `root` slot (e.g. `"."`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
}

impl AddPathsProjectConfig {
    /// Returns the configured project-relative path for `slot`, if set.
    pub fn get(&self, slot: &str) -> Option<&str> {
        match slot {
            "ui" => self.ui.as_deref(),
            "components" => self.components.as_deref(),
            "hooks" => self.hooks.as_deref(),
            "lib" => self.lib.as_deref(),
            "utils" => self.utils.as_deref(),
            "styles" => self.styles.as_deref(),
            "root" => self.root.as_deref(),
            _ => None,
        }
    }
}

/// `[workspace]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WorkspaceProjectConfig {
    /// Default maximum number of workspace packages built or run in parallel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<PositiveIntOrString>,
    /// Glob patterns ignored when computing changed workspace packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_files_ignore_pattern: Option<StringOrStrings>,
    /// Glob patterns marking test-only files for workspace filter diffing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_pattern: Option<StringOrStrings>,
    /// Workspace governance rules verified by `lpm workspace check` and `lpm verify`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<WorkspaceRulesProjectConfig>,
    /// Glob-based workspace import/dependency boundaries verified by `lpm workspace check`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundaries: Option<Vec<WorkspaceBoundaryProjectRule>>,
}

/// Severity level for a workspace governance rule (`"error"`, `"warn"`, or `"off"`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspaceRuleSeverity {
    Off,
    Warn,
    Error,
}

impl WorkspaceRuleSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// `[workspace.rules]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WorkspaceRulesProjectConfig {
    /// Packages that must resolve to a single version, source, and peer context across the workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub singletons: Option<Vec<String>>,
    /// Severity for circular dependencies between workspace members (`"error"`, `"warn"`, or `"off"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_circular_workspace_deps: Option<WorkspaceRuleSeverity>,
}

/// `[[workspace.boundaries]]` entry in `lpm.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WorkspaceBoundaryProjectRule {
    /// Glob matching source workspace member paths or package names (e.g. `"packages/core/*"`).
    pub from: String,
    /// Globs matching denied target member paths or package names (e.g. `["apps/*", "packages/ui/*"]`).
    pub deny: Vec<String>,
}

impl ProjectConfig {
    /// Returns `true` when this repository configures any active workspace
    /// governance rules (`singletons`, `no-circular-workspace-deps`, or
    /// `[[workspace.boundaries]]`).
    pub fn has_workspace_governance(&self) -> bool {
        let Some(ws) = self.workspace.as_ref() else {
            return false;
        };
        let has_singletons = ws
            .rules
            .as_ref()
            .and_then(|r| r.singletons.as_ref())
            .is_some_and(|list| !list.is_empty());
        let has_circular = ws
            .rules
            .as_ref()
            .and_then(|r| r.no_circular_workspace_deps)
            .is_some_and(|sev| sev != WorkspaceRuleSeverity::Off);
        let has_boundaries = ws.boundaries.as_ref().is_some_and(|list| !list.is_empty());
        has_singletons || has_circular || has_boundaries
    }
}

/// `[sandbox]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SandboxProjectConfig {
    /// Lifecycle-script sandbox posture (`"default"`, `"strict"`, or `"none"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SandboxModeSetting>,
    /// Allow falling back to degraded sandbox containment on older Linux kernels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_degraded: Option<BoolOrString>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxModeSetting {
    Default,
    Strict,
    None,
}

impl JsonSchema for SandboxModeSetting {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("SandboxModeSetting")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "enum": ["default", "strict", "none"]
        })
    }
}

/// `[tidy]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TidyProjectConfig {
    /// Package names or globs ignored when reporting unused dependencies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_unused: Option<StringOrStrings>,
    /// Package names or globs ignored when reporting phantom imports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_phantom: Option<StringOrStrings>,
    /// Source file globs skipped during `lpm tidy` scanning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_paths: Option<StringOrStrings>,
}

/// `[policy]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PolicyProjectConfig {
    /// Project-level typosquat guard allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typosquat: Option<TyposquatPolicyProjectConfig>,
}

/// `[policy.typosquat]` table in `lpm.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TyposquatPolicyProjectConfig {
    /// Explicit package names allowed despite looking similar to popular packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<TyposquatAllowProjectEntry>>,
}

/// `[[policy.typosquat.allow]]` entry in `lpm.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TyposquatAllowProjectEntry {
    /// Exact package name being allowed.
    pub package: String,
    /// Human-readable rationale for allowing this package.
    pub reason: String,
    /// Optional target package name this exception is scoped to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similar_to: Option<String>,
    /// Compatibility alias for `similar-to`.
    #[serde(
        rename = "similar_to",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub similar_to_alias: Option<String>,
}

/// Generate the JSON Schema for repository-level `lpm.toml`.
pub fn generate_schema() -> serde_json::Value {
    let mut schema = schemars::schema_for!(ProjectConfig);
    let obj = schema.as_object_mut().expect("schema root is an object");
    obj.insert(
        "$id".to_string(),
        serde_json::Value::String(LPM_TOML_SCHEMA_URL.to_string()),
    );
    obj.insert(
        "title".to_string(),
        serde_json::Value::String("lpm.toml".to_string()),
    );
    obj.insert(
        "description".to_string(),
        serde_json::Value::String(
            "Repository-level LPM CLI defaults and policy. Sits at the project or workspace \
             root alongside package.json and configures save policy, `lpm add` destination \
             paths, workspace execution defaults, sandbox posture, tidy ignores, and \
             typosquat allowlists."
                .to_string(),
        ),
    );
    serde_json::to_value(&schema).expect("schema serializes to JSON")
}

const RACY_CACHE_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileCacheStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(windows)]
    created: Option<SystemTime>,
    #[cfg(windows)]
    file_attributes: u32,
}

impl FileCacheStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt as _;

        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            ctime: meta.ctime(),
            #[cfg(unix)]
            ctime_nsec: meta.ctime_nsec(),
            #[cfg(windows)]
            created: meta.created().ok(),
            #[cfg(windows)]
            file_attributes: meta.file_attributes(),
        }
    }

    fn is_outside_racy_window(&self) -> bool {
        let Some(modified) = self.modified else {
            return false;
        };
        SystemTime::now()
            .duration_since(modified)
            .is_ok_and(|age| age >= RACY_CACHE_WINDOW)
    }
}

#[derive(Clone)]
struct CachedProjectToml {
    stamp: FileCacheStamp,
    table: Arc<toml::map::Map<String, toml::Value>>,
}

fn project_toml_cache() -> &'static Mutex<HashMap<PathBuf, CachedProjectToml>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedProjectToml>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn load_project_toml_table_shared(
    path: &Path,
) -> Result<Option<Arc<toml::map::Map<String, toml::Value>>>, LpmError> {
    let cached_entry = project_toml_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(path).cloned());

    if let Some(cached) = cached_entry {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => {
                let stamp = FileCacheStamp::from_metadata(&meta);
                if cached.stamp == stamp && stamp.is_outside_racy_window() {
                    return Ok(Some(cached.table));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(mut cache) = project_toml_cache().lock() {
                    cache.remove(path);
                }
                return Ok(None);
            }
            _ => {}
        }
    }

    let (raw, meta) = match lpm_common::read_text_regular_file_capped_with_metadata(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(result) => result,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            if let Ok(mut cache) = project_toml_cache().lock()
                && !cache.is_empty()
            {
                cache.remove(path);
            }
            return Ok(None);
        }
        Err(error) => {
            if let Ok(mut cache) = project_toml_cache().lock()
                && !cache.is_empty()
            {
                cache.remove(path);
            }
            return Err(LpmError::Config(error.to_string()));
        }
    };
    let table = match parse_and_validate_project_toml_str(&raw, path) {
        Ok(table) => Arc::new(table),
        Err(error) => {
            if let Ok(mut cache) = project_toml_cache().lock()
                && !cache.is_empty()
            {
                cache.remove(path);
            }
            return Err(error);
        }
    };
    let stamp = FileCacheStamp::from_metadata(&meta);
    if stamp.is_outside_racy_window()
        && let Ok(mut cache) = project_toml_cache().lock()
    {
        if cache.len() >= 128 {
            cache.clear();
        }
        cache.insert(
            path.to_path_buf(),
            CachedProjectToml {
                stamp,
                table: Arc::clone(&table),
            },
        );
    }
    Ok(Some(table))
}

/// Load and strictly validate a repository `lpm.toml` file.
///
/// Returns `Ok(None)` when the file does not exist.
/// Returns `Err(LpmError::Config)` when the file is not a regular file (e.g. a
/// FIFO), cannot be read, fails TOML parsing, is not a top-level table, or
/// violates the typed `lpm.toml` schema.
pub fn load_project_toml_table(
    path: &Path,
) -> Result<Option<toml::map::Map<String, toml::Value>>, LpmError> {
    Ok(load_project_toml_table_shared(path)?.map(|arc| (*arc).clone()))
}

/// Load and strictly validate `<dir>/lpm.toml` if present.
pub fn validate_project_toml_dir(dir: &Path) -> Result<(), LpmError> {
    let _ = load_project_toml_table_shared(&dir.join("lpm.toml"))?;
    Ok(())
}

/// Parse and strictly validate raw TOML text into a typed [`ProjectConfig`].
pub fn parse_project_config_str(raw: &str, path: &Path) -> Result<ProjectConfig, LpmError> {
    let table = parse_and_validate_project_toml_str(raw, path)?;
    toml::Value::Table(table)
        .try_into::<ProjectConfig>()
        .map_err(|e| LpmError::Config(format!("failed to decode {}: {e}", path.display())))
}

/// Load and strictly validate `<dir>/lpm.toml` into a typed [`ProjectConfig`],
/// returning `Ok(None)` when `lpm.toml` does not exist.
pub fn load_project_config_dir(dir: &Path) -> Result<Option<ProjectConfig>, LpmError> {
    let path = dir.join("lpm.toml");
    let Some(table) = load_project_toml_table_shared(&path)? else {
        return Ok(None);
    };
    let config = toml::Value::Table((*table).clone())
        .try_into::<ProjectConfig>()
        .map_err(|e| LpmError::Config(format!("failed to decode {}: {e}", path.display())))?;
    Ok(Some(config))
}

/// Parse raw TOML text as a repository `lpm.toml` table and validate its schema.
pub fn parse_and_validate_project_toml_str(
    raw: &str,
    path: &Path,
) -> Result<toml::map::Map<String, toml::Value>, LpmError> {
    let parsed: toml::Value = toml::from_str(raw)
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;
    let toml::Value::Table(table) = parsed else {
        return Err(LpmError::Config(format!(
            "{} must be a TOML table at the top level",
            path.display()
        )));
    };
    validate_project_toml_table(&table, path)?;
    Ok(table)
}

/// Validate that every key, section container, and leaf value in a repository
/// `lpm.toml` table conforms to the typed `lpm.toml` schema.
pub fn validate_project_toml_table(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<(), LpmError> {
    for (key, value) in table {
        if !TOP_LEVEL_KEYS.contains(&key.as_str()) {
            return Err(unknown_key_error(path, None, key, TOP_LEVEL_KEYS));
        }
        match key.as_str() {
            "$schema" => {
                if !value.is_str() {
                    return Err(LpmError::Config(format!(
                        "{}: `$schema` must be a string, got {}",
                        path.display(),
                        value.type_str()
                    )));
                }
            }
            "save-prefix" => {
                let s = value.as_str().ok_or_else(|| {
                    LpmError::Config(format!(
                        "{}: `save-prefix` must be a string (\"^\", \"~\", or \"\"), got {}",
                        path.display(),
                        value.type_str()
                    ))
                })?;
                if s == "*" {
                    return Err(LpmError::Config(format!(
                        "{}: wildcard `save-prefix` '*' is not allowed; expected \"^\", \"~\", or \"\"",
                        path.display()
                    )));
                }
                if !matches!(s, "^" | "~" | "") {
                    return Err(LpmError::Config(format!(
                        "{}: invalid `save-prefix` `{}`; expected \"^\", \"~\", or \"\"",
                        path.display(),
                        truncate_key_for_display(s)
                    )));
                }
            }
            "save-exact" => {
                validate_bool_or_string(path, key, value)?;
            }
            "prefer-offline" => {
                validate_prefer_offline_bool(path, key, value)?;
            }
            "resolution-mode" => {
                let s = value.as_str().ok_or_else(|| {
                    LpmError::Config(format!(
                        "{}: `resolution-mode` must be a string (\"highest\" or \"lowest-direct\"), got {}",
                        path.display(),
                        value.type_str()
                    ))
                })?;
                let trimmed = s.trim();
                if !trimmed.eq_ignore_ascii_case("highest")
                    && !trimmed.eq_ignore_ascii_case("lowest-direct")
                {
                    return Err(LpmError::Config(format!(
                        "{}: invalid `resolution-mode` `{}`; expected \"highest\" or \"lowest-direct\"",
                        path.display(),
                        truncate_key_for_display(trimmed)
                    )));
                }
            }
            "package-import-method" => {
                let s = value.as_str().ok_or_else(|| {
                    LpmError::Config(format!(
                        "{}: `package-import-method` must be a string (\"auto\", \"hardlink\", \"clone\", or \"copy\"), got {}",
                        path.display(),
                        value.type_str()
                    ))
                })?;
                let trimmed = s.trim();
                if lpm_common::PackageImportMethod::parse(trimmed).is_none() {
                    return Err(LpmError::Config(format!(
                        "{}: invalid `package-import-method` `{}`; expected \"auto\", \"hardlink\", \"clone\", or \"copy\"",
                        path.display(),
                        truncate_key_for_display(trimmed)
                    )));
                }
            }
            "pm-on-fail" => {
                let s = value.as_str().ok_or_else(|| {
                    LpmError::Config(format!(
                        "{}: `pm-on-fail` must be a string (\"ignore\", \"warn\", or \"error\"), got {}",
                        path.display(),
                        value.type_str()
                    ))
                })?;
                let trimmed = s.trim();
                if trimmed.eq_ignore_ascii_case("download") {
                    return Err(LpmError::Config(format!(
                        "{}: `pm-on-fail = \"download\"` is a machine-global opt-in and cannot be enabled from a repository lpm.toml; set it in ~/.lpm/config.toml (`lpm config set pm-on-fail download`) or `LPM_PM_ON_FAIL=download`",
                        path.display()
                    )));
                }
                if !trimmed.eq_ignore_ascii_case("ignore")
                    && !trimmed.eq_ignore_ascii_case("warn")
                    && !trimmed.eq_ignore_ascii_case("error")
                {
                    return Err(LpmError::Config(format!(
                        "{}: invalid `pm-on-fail` `{}`; expected \"ignore\", \"warn\", or \"error\"",
                        path.display(),
                        truncate_key_for_display(trimmed)
                    )));
                }
            }
            "add" => {
                let section = require_table(path, "add", value)?;
                validate_section_keys(path, "add", section, ADD_KEYS)?;
                if let Some(paths_value) = section.get("paths") {
                    let paths_table = require_table(path, "add.paths", paths_value)?;
                    validate_section_keys(path, "add.paths", paths_table, ADD_PATHS_KEYS)?;
                    for slot in ADD_PATHS_KEYS {
                        if let Some(slot_value) = paths_table.get(*slot) {
                            validate_add_slot_path(path, &format!("add.paths.{slot}"), slot_value)?;
                        }
                    }
                }
            }
            "workspace" => {
                let section = require_table(path, "workspace", value)?;
                validate_section_keys(path, "workspace", section, WORKSPACE_KEYS)?;
                if let Some(concurrency) = section.get("concurrency") {
                    validate_positive_int_or_string(path, "workspace.concurrency", concurrency)?;
                }
                for list_key in ["changed-files-ignore-pattern", "test-pattern"] {
                    if let Some(patterns) = section.get(list_key) {
                        validate_string_or_strings(
                            path,
                            &format!("workspace.{list_key}"),
                            patterns,
                        )?;
                    }
                }
                if let Some(rules_value) = section.get("rules") {
                    let rules = require_table(path, "workspace.rules", rules_value)?;
                    validate_section_keys(path, "workspace.rules", rules, WORKSPACE_RULES_KEYS)?;
                    if let Some(singletons_value) = rules.get("singletons") {
                        let items = singletons_value.as_array().ok_or_else(|| {
                            LpmError::Config(format!(
                                "{}: `workspace.rules.singletons` must be an array of package names, got {}",
                                path.display(),
                                singletons_value.type_str()
                            ))
                        })?;
                        for (idx, item) in items.iter().enumerate() {
                            let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                            else {
                                return Err(LpmError::Config(format!(
                                    "{}: `workspace.rules.singletons[{idx}]` must be a non-empty package name string",
                                    path.display()
                                )));
                            };
                            validate_singleton_package_name(
                                path,
                                &format!("workspace.rules.singletons[{idx}]"),
                                s,
                            )?;
                        }
                    }
                    if let Some(circular_value) = rules.get("no-circular-workspace-deps") {
                        let s = circular_value.as_str().ok_or_else(|| {
                            LpmError::Config(format!(
                                "{}: `workspace.rules.no-circular-workspace-deps` must be a string (\"error\", \"warn\", or \"off\"), got {}",
                                path.display(),
                                circular_value.type_str()
                            ))
                        })?;
                        if !matches!(s, "error" | "warn" | "off") {
                            return Err(LpmError::Config(format!(
                                "{}: invalid `workspace.rules.no-circular-workspace-deps` `{}`; expected \"error\", \"warn\", or \"off\"",
                                path.display(),
                                truncate_key_for_display(s)
                            )));
                        }
                    }
                }
                if let Some(boundaries_value) = section.get("boundaries") {
                    let entries = boundaries_value.as_array().ok_or_else(|| {
                        LpmError::Config(format!(
                            "{}: `workspace.boundaries` must be an array of tables (`[[workspace.boundaries]]`), got {}",
                            path.display(),
                            boundaries_value.type_str()
                        ))
                    })?;
                    for (index, entry) in entries.iter().enumerate() {
                        let entry_table = entry.as_table().ok_or_else(|| {
                            LpmError::Config(format!(
                                "{}: `workspace.boundaries[{index}]` must be a TOML table, got {}",
                                path.display(),
                                entry.type_str()
                            ))
                        })?;
                        validate_section_keys(
                            path,
                            "workspace.boundaries",
                            entry_table,
                            WORKSPACE_BOUNDARY_KEYS,
                        )?;
                        let from = entry_table
                            .get("from")
                            .and_then(toml::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                LpmError::Config(format!(
                                    "{}: `workspace.boundaries[{index}]` requires a non-empty string `from`",
                                    path.display()
                                ))
                            })?;
                        validate_boundary_glob(
                            path,
                            &format!("workspace.boundaries[{index}].from"),
                            from,
                        )?;
                        let deny_items = entry_table
                            .get("deny")
                            .and_then(toml::Value::as_array)
                            .filter(|arr| !arr.is_empty())
                            .ok_or_else(|| {
                                LpmError::Config(format!(
                                    "{}: `workspace.boundaries[{index}]` requires a non-empty string array `deny`",
                                    path.display()
                                ))
                            })?;
                        for (deny_idx, deny_item) in deny_items.iter().enumerate() {
                            let pattern = deny_item
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    LpmError::Config(format!(
                                        "{}: `workspace.boundaries[{index}].deny[{deny_idx}]` must be a non-empty glob string",
                                        path.display()
                                    ))
                                })?;
                            validate_boundary_glob(
                                path,
                                &format!("workspace.boundaries[{index}].deny[{deny_idx}]"),
                                pattern,
                            )?;
                        }
                    }
                }
            }
            "sandbox" => {
                let section = require_table(path, "sandbox", value)?;
                validate_section_keys(path, "sandbox", section, SANDBOX_KEYS)?;
                if let Some(mode) = section.get("mode") {
                    let s = mode.as_str().ok_or_else(|| {
                        LpmError::Config(format!(
                            "{}: `sandbox.mode` must be a string (\"default\", \"strict\", or \"none\"), got {}",
                            path.display(),
                            mode.type_str()
                        ))
                    })?;
                    if !matches!(s, "default" | "strict" | "none") {
                        return Err(LpmError::Config(format!(
                            "{}: invalid `sandbox.mode` `{}`; expected \"default\", \"strict\", or \"none\"",
                            path.display(),
                            truncate_key_for_display(s)
                        )));
                    }
                }
                if let Some(allow_degraded) = section.get("allow-degraded") {
                    validate_bool_or_string(path, "sandbox.allow-degraded", allow_degraded)?;
                }
            }
            "tidy" => {
                let section = require_table(path, "tidy", value)?;
                validate_section_keys(path, "tidy", section, TIDY_KEYS)?;
                for list_key in TIDY_KEYS {
                    if let Some(patterns) = section.get(*list_key) {
                        validate_string_or_strings(path, &format!("tidy.{list_key}"), patterns)?;
                    }
                }
            }
            "policy" => {
                let section = require_table(path, "policy", value)?;
                validate_section_keys(path, "policy", section, POLICY_KEYS)?;
                if let Some(typosquat_value) = section.get("typosquat") {
                    let typosquat = require_table(path, "policy.typosquat", typosquat_value)?;
                    validate_section_keys(
                        path,
                        "policy.typosquat",
                        typosquat,
                        POLICY_TYPOSQUAT_KEYS,
                    )?;
                    if let Some(allow_value) = typosquat.get("allow") {
                        let entries = allow_value.as_array().ok_or_else(|| {
                            LpmError::Config(format!(
                                "{}: `policy.typosquat.allow` must be an array of tables, got {}",
                                path.display(),
                                allow_value.type_str()
                            ))
                        })?;
                        for (index, entry) in entries.iter().enumerate() {
                            let entry_table = entry.as_table().ok_or_else(|| {
                                LpmError::Config(format!(
                                    "{}: `policy.typosquat.allow[{index}]` must be a TOML table, got {}",
                                    path.display(),
                                    entry.type_str()
                                ))
                            })?;
                            validate_section_keys(
                                path,
                                "policy.typosquat.allow",
                                entry_table,
                                POLICY_TYPOSQUAT_ALLOW_KEYS,
                            )?;
                            let package = entry_table
                                .get("package")
                                .and_then(toml::Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    LpmError::Config(format!(
                                        "{}: `policy.typosquat.allow[{index}]` requires a non-empty string `package`",
                                        path.display()
                                    ))
                                })?;
                            let _ = entry_table
                                .get("reason")
                                .and_then(toml::Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    LpmError::Config(format!(
                                        "{}: `policy.typosquat.allow` entry for `{}` requires a non-empty string `reason`",
                                        path.display(),
                                        truncate_key_for_display(package)
                                    ))
                                })?;
                            if entry_table.contains_key("similar-to")
                                && entry_table.contains_key("similar_to")
                            {
                                return Err(LpmError::Config(format!(
                                    "{}: use only one of `similar-to` or `similar_to` in `policy.typosquat.allow[{index}]`",
                                    path.display()
                                )));
                            }
                            if let Some(sim) = entry_table
                                .get("similar-to")
                                .or_else(|| entry_table.get("similar_to"))
                                && !sim.is_str()
                            {
                                return Err(LpmError::Config(format!(
                                    "{}: `policy.typosquat.allow[{index}].similar-to` must be a string, got {}",
                                    path.display(),
                                    sim.type_str()
                                )));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_add_slot_path(path: &Path, field: &str, value: &toml::Value) -> Result<(), LpmError> {
    let raw = value.as_str().ok_or_else(|| {
        LpmError::Config(format!(
            "{}: `{field}` must be a string, got {}",
            path.display(),
            value.type_str()
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LpmError::Config(format!(
            "{}: `{field}` cannot be empty",
            path.display()
        )));
    }
    if raw != trimmed {
        return Err(LpmError::Config(format!(
            "{}: `{field}` cannot have leading or trailing whitespace",
            path.display()
        )));
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(LpmError::Config(format!(
            "{}: `{field}` cannot contain control characters",
            path.display()
        )));
    }
    if raw.contains('\\') {
        return Err(LpmError::Config(format!(
            "{}: `{field}` must use `/` as path separator",
            path.display()
        )));
    }
    let parsed = Path::new(trimmed);
    if parsed.is_absolute()
        || parsed.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(LpmError::Config(format!(
            "{}: `{field}` must be a project-relative path without `..`",
            path.display()
        )));
    }
    if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        return Err(LpmError::Config(format!(
            "{}: `{field}` must be a project-relative path",
            path.display()
        )));
    }
    if parsed.components().any(|component| {
        matches!(component, std::path::Component::Normal(name) if lpm_common::project_state::is_project_state_name(name)
            || name.to_str().is_some_and(lpm_common::names::is_git_dir_name))
    }) {
        return Err(LpmError::Config(format!(
            "{}: `{field}` cannot target reserved `.lpm` or `.git` directories",
            path.display()
        )));
    }
    if parsed.components().any(|component| {
        matches!(component, std::path::Component::Normal(name) if name
            .to_str()
            .is_some_and(|s| s.ends_with('.') || s.ends_with(' ')))
    }) {
        return Err(LpmError::Config(format!(
            "{}: `{field}` path segments cannot end with a dot or space",
            path.display()
        )));
    }
    Ok(())
}

/// Emit a one-time deprecation warning when a workspace member directory holds
/// its own `lpm.toml` distinct from the workspace root.
pub fn warn_deprecated_member_lpm_toml(member_lpm_toml: &Path, workspace_root: &Path) {
    static WARNED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let seen = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    if let Ok(guard) = seen.lock()
        && guard.contains(member_lpm_toml)
    {
        return;
    }
    let canonical = member_lpm_toml
        .canonicalize()
        .unwrap_or_else(|_| member_lpm_toml.to_path_buf());
    let should_warn = seen.lock().map_or(true, |mut guard| {
        if guard.contains(&canonical) {
            guard.insert(member_lpm_toml.to_path_buf());
            return false;
        }
        guard.insert(member_lpm_toml.to_path_buf());
        guard.insert(canonical);
        true
    });
    if should_warn {
        let member_raw = member_lpm_toml.display().to_string();
        let root_raw = workspace_root.join("lpm.toml").display().to_string();
        let member_display = lpm_common::sanitize_terminal_inline(&member_raw);
        let root_display = lpm_common::sanitize_terminal_inline(&root_raw);
        eprintln!(
            "warning: member-level `{member_display}` is deprecated and will be ignored in a \
             future release; move repository defaults to the workspace root `{root_display}`."
        );
    }
}

fn require_table<'a>(
    path: &Path,
    section: &str,
    value: &'a toml::Value,
) -> Result<&'a toml::map::Map<String, toml::Value>, LpmError> {
    value.as_table().ok_or_else(|| {
        LpmError::Config(format!(
            "{}: `[{section}]` must be a TOML table, got {}",
            path.display(),
            value.type_str()
        ))
    })
}

fn validate_prefer_offline_bool(
    path: &Path,
    key: &str,
    value: &toml::Value,
) -> Result<(), LpmError> {
    match value {
        toml::Value::Boolean(_) => Ok(()),
        toml::Value::String(s) => {
            if crate::prefer_offline_config::parse_prefer_offline_bool(s).is_some() {
                Ok(())
            } else {
                Err(LpmError::Config(format!(
                    "{}: invalid `{key}` `{}`; expected a boolean or one of \"true\", \"false\", \"1\", \"0\", \"yes\", \"no\", \"on\", \"off\", \"enabled\", \"disabled\"",
                    path.display(),
                    truncate_key_for_display(s)
                )))
            }
        }
        _ => Err(LpmError::Config(format!(
            "{}: `{key}` must be a boolean (`true` or `false`), got {}",
            path.display(),
            value.type_str()
        ))),
    }
}

fn validate_bool_or_string(path: &Path, key: &str, value: &toml::Value) -> Result<(), LpmError> {
    let valid = match value {
        toml::Value::Boolean(_) => true,
        toml::Value::String(s) => matches!(s.as_str(), "true" | "false" | "1" | "0" | "yes" | "no"),
        _ => false,
    };
    if !valid {
        return Err(LpmError::Config(format!(
            "{}: `{key}` must be a boolean or one of \"true\", \"false\", \"1\", \"0\", \"yes\", \"no\", got {}",
            path.display(),
            value.type_str()
        )));
    }
    Ok(())
}

fn validate_positive_int_or_string(
    path: &Path,
    key: &str,
    value: &toml::Value,
) -> Result<(), LpmError> {
    let valid = match value {
        toml::Value::Integer(n) => usize::try_from(*n)
            .ok()
            .and_then(std::num::NonZeroUsize::new)
            .is_some(),
        toml::Value::String(s) => {
            crate::workspace_concurrency_config::parse_workspace_concurrency(s).is_ok()
        }
        _ => false,
    };
    if !valid {
        return Err(LpmError::Config(format!(
            "{}: `{key}` must be a positive integer (>= 1), got {}",
            path.display(),
            value.type_str()
        )));
    }
    Ok(())
}

fn validate_singleton_package_name(path: &Path, key: &str, name: &str) -> Result<(), LpmError> {
    let valid_segment = |seg: &str| {
        !seg.is_empty()
            && !seg.starts_with('.')
            && !seg.starts_with('_')
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    };
    let valid = !name.is_empty()
        && name.len() <= 214
        && !name.eq_ignore_ascii_case("node_modules")
        && !name.eq_ignore_ascii_case("favicon.ico")
        && if let Some(rest) = name.strip_prefix('@') {
            match rest.split_once('/') {
                Some((scope, pkg)) => {
                    !pkg.contains('/') && valid_segment(scope) && valid_segment(pkg)
                }
                None => false,
            }
        } else {
            !name.contains('/') && !name.contains('@') && valid_segment(name)
        };
    if !valid {
        return Err(LpmError::Config(format!(
            "{}: invalid package name `{}` in `{key}`; expected a bare npm package name (e.g. `react` or `@scope/pkg`)",
            path.display(),
            truncate_key_for_display(name)
        )));
    }
    Ok(())
}

/// Normalize a boundary glob string consistently between config validation and
/// governance evaluation.
pub fn normalize_boundary_glob(pattern: &str) -> String {
    let mut s = pattern.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_end_matches('/').to_owned()
}

fn validate_boundary_glob(path: &Path, key: &str, pattern: &str) -> Result<(), LpmError> {
    let normalized = normalize_boundary_glob(pattern);
    if normalized.is_empty() {
        return Err(LpmError::Config(format!(
            "{}: boundary pattern `{}` in `{key}` normalizes to an empty pattern",
            path.display(),
            truncate_key_for_display(pattern)
        )));
    }
    globset::GlobBuilder::new(&normalized)
        .literal_separator(true)
        .build()
        .map_err(|err| {
            LpmError::Config(format!(
                "{}: invalid glob pattern `{}` in `{key}`: {err}",
                path.display(),
                truncate_key_for_display(pattern)
            ))
        })?;
    Ok(())
}

fn validate_string_or_strings(path: &Path, key: &str, value: &toml::Value) -> Result<(), LpmError> {
    match value {
        toml::Value::String(_) => Ok(()),
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                if !item.is_str() {
                    return Err(LpmError::Config(format!(
                        "{}: `{key}[{idx}]` must be a string, got {}",
                        path.display(),
                        item.type_str()
                    )));
                }
            }
            Ok(())
        }
        _ => Err(LpmError::Config(format!(
            "{}: `{key}` must be a string or array of strings, got {}",
            path.display(),
            value.type_str()
        ))),
    }
}

fn validate_section_keys(
    path: &Path,
    section: &str,
    table: &toml::map::Map<String, toml::Value>,
    allowed: &[&str],
) -> Result<(), LpmError> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(unknown_key_error(path, Some(section), key, allowed));
        }
    }
    Ok(())
}

fn truncate_key_for_display(key: &str) -> String {
    let sanitized = lpm_common::sanitize_terminal_inline(key);
    if sanitized.len() <= MAX_ECHOED_KEY_LEN {
        return sanitized.into_owned();
    }
    let mut end = MAX_ECHOED_KEY_LEN;
    while !sanitized.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &sanitized[..end])
}

fn unknown_key_error(path: &Path, section: Option<&str>, key: &str, allowed: &[&str]) -> LpmError {
    let display_key = truncate_key_for_display(key);
    let qualified = match section {
        Some(section) => format!("{section}.{display_key}"),
        None => display_key,
    };
    let hint = wrong_home_hint(section, key).or_else(|| nearest_key_hint(key, allowed));
    let valid_list = allowed.join(", ");
    match hint {
        Some(hint) => LpmError::Config(format!(
            "{}: unknown key `{qualified}` in lpm.toml. {hint} Valid keys here: {valid_list}. \
             Run `lpm schema lpm.toml` for the full schema.",
            path.display()
        )),
        None => LpmError::Config(format!(
            "{}: unknown key `{qualified}` in lpm.toml. Valid keys here: {valid_list}. \
             Run `lpm schema lpm.toml` for the full schema.",
            path.display()
        )),
    }
}

fn wrong_home_hint(section: Option<&str>, key: &str) -> Option<String> {
    if let Some(section) = section {
        if section == "workspace" {
            return match key {
                "members" | "packages" | "workspaces" | "catalog" | "catalogs" => Some(
                    "Workspace membership and catalogs belong in `package.json` or \
                     `pnpm-workspace.yaml`, not `lpm.toml`."
                        .to_string(),
                ),
                _ => None,
            };
        }
        return None;
    }

    match key {
        "concurrency" | "workspace-concurrency" => Some(
            "Use `[workspace] concurrency = ...` in `lpm.toml`, or `workspace-concurrency` in `~/.lpm/config.toml`."
                .to_string(),
        ),
        "changed-files-ignore-pattern" | "test-pattern" => Some(format!(
            "Place `{key}` inside the `[workspace]` table in `lpm.toml`."
        )),
        "singletons" | "no-circular-workspace-deps" => Some(format!(
            "Place `{key}` inside the `[workspace.rules]` table in `lpm.toml`."
        )),
        "boundaries" => Some(
            "Define workspace boundary rules using `[[workspace.boundaries]]` in `lpm.toml`."
                .to_string(),
        ),
        "rules" => Some(
            "Place workspace governance rules inside `[workspace.rules]` in `lpm.toml`.".to_string(),
        ),
        "mode" | "allow-degraded" => Some(format!(
            "Place `{key}` inside the `[sandbox]` table in `lpm.toml`."
        )),
        "ignore-unused" | "ignore-phantom" | "ignore-paths" => Some(format!(
            "Place `{key}` inside the `[tidy]` table in `lpm.toml`."
        )),
        "typosquat" => Some(
            "Place typosquat allowlist entries under `[[policy.typosquat.allow]]` in `lpm.toml`."
                .to_string(),
        ),
        "tasks" | "runtime" | "tools" | "env" | "envSchema" | "env-schema" | "services"
        | "proxy" | "tunnel" | "cert" | "publish" | "remoteCache" | "remote-cache"
        | "environments" | "vault" | "vaultSync" | "vault-sync" => Some(format!(
            "`{key}` belongs in `lpm.json`, not `lpm.toml`."
        )),
        "resolutionMode" => Some(
            "Use `resolution-mode` in `lpm.toml`, or `resolutionMode` under `\"lpm\"` in `package.json`."
                .to_string(),
        ),
        "minimumReleaseAgePolicy" | "minimum-release-age-policy" => Some(
            "Use `\"lpm\": { \"minimumReleaseAgePolicy\": ... }` in `package.json` or `release-age-policy` in `~/.lpm/config.toml`, not `lpm.toml`."
                .to_string(),
        ),
        "minimumReleaseAge" | "minimum-release-age" | "minimum-release-age-secs" => Some(
            "Use `\"lpm\": { \"minimumReleaseAge\": ... }` in `package.json` or `minimum-release-age` in `~/.lpm/config.toml`, not `lpm.toml`."
                .to_string(),
        ),
        "minimumReleaseAgeExclude" | "minimum-release-age-exclude" => Some(
            "Use `\"lpm\": { \"minimumReleaseAgeExclude\": [...] }` in `package.json` or `minimum-release-age-exclude` in `~/.lpm/config.toml`, not `lpm.toml`."
                .to_string(),
        ),
        "minimumReleaseAgeAllowUnverifiableRegistries"
        | "minimum-release-age-allow-unverifiable-registries" => Some(
            "`minimum-release-age-allow-unverifiable-registries` is only permitted in `~/.lpm/config.toml` or managed security policy, never in repository files (`lpm.toml` or `package.json`)."
                .to_string(),
        ),
        "linker"
        | "overrides"
        | "patchedDependencies"
        | "patched-dependencies"
        | "peerDependencyRules"
        | "peer-dependency-rules"
        | "packageExtensions"
        | "package-extensions"
        | "strictDeps"
        | "strict-deps"
        | "engineStrict"
        | "engine-strict"
        | "scriptPolicy"
        | "script-policy"
        | "trustedDependencies"
        | "trusted-dependencies"
        | "triageAdvisor"
        | "triage-advisor"
        | "autoInstallPeers"
        | "auto-install-peers"
        | "dedupePeerDependents"
        | "dedupe-peer-dependents"
        | "strictPeerDependencies"
        | "strict-peer-dependencies"
        | "catalogMode"
        | "catalog-mode"
        | "cleanupUnusedCatalogs"
        | "cleanup-unused-catalogs"
        | "injectWorkspacePackages"
        | "inject-workspace-packages"
        | "verifyDepsBeforeRun"
        | "verify-deps-before-run"
        | "queries"
        | "audit"
        | "skills" => Some(format!(
            "`{key}` belongs in `package.json` under `\"lpm\"`, not `lpm.toml`."
        )),
        "workspaces" | "members" | "packages" | "catalog" | "catalogs" | "pnpm" => Some(
            "Workspace membership and catalogs belong in `package.json` or \
             `pnpm-workspace.yaml`, not `lpm.toml`."
                .to_string(),
        ),
        "components" | "aliases" | "registry" | "source" => Some(format!(
            "`{key}` belongs in `lpm.config.json` (for `lpm add` source packages), not `lpm.toml`."
        )),
        "force-security-floor"
        | "max-sandbox-write-roots"
        | "script-read-allow"
        | "integrity"
        | "typosquat-guard"
        | "firewall"
        | "sigstore"
        | "socket"
        | "signatures"
        | "trust-policy"
        | "trust-policy-exclude"
        | "trust-policy-ignore-after-secs"
        | "block-exotic-subdeps"
        | "audit-after-install"
        | "noSkills"
        | "lpm-skills"
        | "source-analysis"
        | "lpm-security-insights" => Some(format!(
            "`{key}` is a machine-global setting and belongs in `~/.lpm/config.toml`, not `lpm.toml`."
        )),
        _ => None,
    }
}

pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    strsim::levenshtein(a, b)
}

fn nearest_key_hint(key: &str, allowed: &[&str]) -> Option<String> {
    if key.len() > MAX_TYPO_MATCH_KEY_LEN {
        return None;
    }
    let max_distance = if key.len() <= 6 { 2 } else { 3 };
    let mut best: Option<(&str, usize)> = None;
    for candidate in allowed {
        let distance = levenshtein_distance(key, candidate);
        if distance <= max_distance && best.is_none_or(|(_, best_dist)| distance < best_dist) {
            best = Some((*candidate, distance));
        }
    }
    best.map(|(candidate, _)| format!("Did you mean `{candidate}`?"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_full_project_config_passes_validation() {
        let toml = r#"
"$schema" = "https://cli.lpm.dev/schemas/lpm.toml.json"
save-prefix = "~"
save-exact = false
prefer-offline = true
resolution-mode = "lowest-direct"
pm-on-fail = "warn"

[workspace]
concurrency = 4
changed-files-ignore-pattern = ["**/README.md"]
test-pattern = "**/*.test.ts"

[sandbox]
mode = "strict"
allow-degraded = false

[tidy]
ignore-unused = ["typescript"]
ignore-phantom = ["virtual:*"]
ignore-paths = ["dist/**"]

[[policy.typosquat.allow]]
package = "axois"
reason = "intentional internal mirror"
similar-to = "axios"
"#;
        parse_and_validate_project_toml_str(toml, Path::new("lpm.toml"))
            .expect("all documented lpm.toml keys must validate cleanly");
    }

    #[test]
    fn unknown_top_level_lpm_json_key_names_lpm_json_as_home() {
        let err = parse_and_validate_project_toml_str(
            "[tasks]\nbuild = \"tsc\"\n",
            Path::new("lpm.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown key `tasks`"), "{err}");
        assert!(err.contains("lpm.json"), "{err}");
        assert!(err.contains("lpm schema lpm.toml"), "{err}");
    }

    #[test]
    fn unknown_top_level_package_json_key_names_package_json_as_home() {
        let err =
            parse_and_validate_project_toml_str("linker = \"isolated\"\n", Path::new("lpm.toml"))
                .unwrap_err()
                .to_string();
        assert!(err.contains("unknown key `linker`"), "{err}");
        assert!(err.contains("package.json"), "{err}");
    }

    #[test]
    fn unknown_workspace_concurrency_at_top_level_suggests_nested_table() {
        let err = parse_and_validate_project_toml_str(
            "workspace-concurrency = 4\n",
            Path::new("lpm.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("[workspace] concurrency"), "{err}");
    }

    #[test]
    fn typed_project_config_accepts_padded_case_variants_and_rejects_bad_governance_values() {
        let cfg = parse_project_config_str(
            "resolution-mode = \" HIGHEST \"\npm-on-fail = \" WARN \"\n",
            Path::new("lpm.toml"),
        )
        .expect("padded case-insensitive resolution-mode and pm-on-fail must decode");
        assert!(matches!(
            cfg.resolution_mode,
            Some(ResolutionModeSetting::Highest)
        ));
        assert!(matches!(cfg.pm_on_fail, Some(ProjectPmOnFailSetting::Warn)));

        assert!(
            parse_project_config_str(
                "[workspace.rules]\nsingletons = [\"react@18\"]\n",
                Path::new("lpm.toml"),
            )
            .is_err()
        );
        assert!(
            parse_project_config_str(
                "[workspace.rules]\nsingletons = [\"@scope\"]\n",
                Path::new("lpm.toml"),
            )
            .is_err()
        );
        assert!(
            parse_project_config_str(
                "[[workspace.boundaries]]\nfrom = \"./\"\ndeny = [\"apps/*\"]\n",
                Path::new("lpm.toml"),
            )
            .is_err()
        );
    }

    #[test]
    fn typo_in_workspace_table_suggests_nearest_valid_key() {
        let err = parse_and_validate_project_toml_str(
            "[workspace]\nconcurency = 4\n",
            Path::new("lpm.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("workspace.concurency"), "{err}");
        assert!(err.contains("Did you mean `concurrency`?"), "{err}");
    }

    #[test]
    fn typo_in_sandbox_table_is_rejected_with_suggestion() {
        let err = parse_and_validate_project_toml_str(
            "[sandbox]\nallow_degraded = true\n",
            Path::new("lpm.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("sandbox.allow_degraded"), "{err}");
        assert!(err.contains("Did you mean `allow-degraded`?"), "{err}");
    }

    #[test]
    fn unknown_key_inside_typosquat_allow_entry_is_rejected() {
        let err = parse_and_validate_project_toml_str(
            "[[policy.typosquat.allow]]\npackage = \"axois\"\nreason = \"ok\"\nextra = true\n",
            Path::new("lpm.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("policy.typosquat.allow.extra"), "{err}");
    }

    #[test]
    fn leaf_value_type_errors_are_rejected_at_validation_time() {
        for bad in [
            "[tidy]\nignore-unused = 42\n",
            "[[policy.typosquat.allow]]\npackage = \"axois\"\n",
            "save-prefix = \"*\"\n",
            "save-exact = \"maybe\"\n",
            "pm-on-fail = \"download\"\n",
            "[workspace]\nconcurrency = 0\n",
            "[sandbox]\nmode = \"bogus\"\n",
        ] {
            assert!(
                parse_and_validate_project_toml_str(bad, Path::new("lpm.toml")).is_err(),
                "expected invalid value to fail validation: {bad}"
            );
        }
    }

    #[test]
    fn non_table_section_error_reports_type_name_without_echoing_payload() {
        let huge = format!("workspace = \"{}\"\n", "x".repeat(2048));
        let err = parse_and_validate_project_toml_str(&huge, Path::new("lpm.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("got string"), "{err}");
        assert!(err.len() < 512, "error echoed payload: len={}", err.len());
    }

    #[test]
    fn oversized_unknown_key_truncates_and_skips_levenshtein() {
        let huge_key = "k".repeat(2048);
        let toml = format!("\"{huge_key}\" = 1\n");
        let err = parse_and_validate_project_toml_str(&toml, Path::new("lpm.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown key"), "{err}");
        assert!(err.len() < 512, "error echoed full key: len={}", err.len());
    }

    #[test]
    fn minimum_release_age_policy_hint_names_actual_target_keys() {
        let err = parse_and_validate_project_toml_str(
            "minimum-release-age-policy = \"strict\"\n",
            Path::new("lpm.toml"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("minimumReleaseAgePolicy"), "{err}");
        assert!(err.contains("release-age-policy"), "{err}");
    }

    fn resolve_schema_props<'a>(
        root: &'a serde_json::Value,
        node: &'a serde_json::Value,
    ) -> &'a serde_json::Map<String, serde_json::Value> {
        if let Some(props) = node.get("properties").and_then(|v| v.as_object()) {
            return props;
        }
        if let Some(ref_path) = node.get("$ref").and_then(|v| v.as_str()) {
            let def_name = ref_path.strip_prefix("#/$defs/").expect("local $defs ref");
            return resolve_schema_props(root, &root["$defs"][def_name]);
        }
        if let Some(any_of) = node.get("anyOf").and_then(|v| v.as_array()) {
            for arm in any_of {
                if arm.get("type").and_then(|v| v.as_str()) == Some("null") {
                    continue;
                }
                return resolve_schema_props(root, arm);
            }
        }
        panic!("could not resolve object properties in schema node: {node}");
    }

    #[test]
    fn generated_schema_matches_validator_key_lists_bidirectionally_at_every_level() {
        let schema = generate_schema();
        assert_eq!(schema["$id"].as_str(), Some(LPM_TOML_SCHEMA_URL));
        assert_eq!(schema["title"].as_str(), Some("lpm.toml"));
        assert_eq!(schema["additionalProperties"].as_bool(), Some(false));

        let assert_keys_match =
            |props: &serde_json::Map<String, serde_json::Value>, allowed: &[&str], label: &str| {
                let schema_keys: HashSet<&str> = props.keys().map(String::as_str).collect();
                let validator_keys: HashSet<&str> = allowed.iter().copied().collect();
                assert_eq!(
                    schema_keys, validator_keys,
                    "schema/validator key mismatch at {label}"
                );
            };

        let top = resolve_schema_props(&schema, &schema);
        assert_keys_match(top, TOP_LEVEL_KEYS, "root");
        let workspace = resolve_schema_props(&schema, &top["workspace"]);
        assert_keys_match(workspace, WORKSPACE_KEYS, "workspace");
        assert_keys_match(
            resolve_schema_props(&schema, &workspace["rules"]),
            WORKSPACE_RULES_KEYS,
            "workspace.rules",
        );
        let boundary_items = workspace["boundaries"]
            .get("items")
            .cloned()
            .or_else(|| {
                workspace["boundaries"]
                    .get("anyOf")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter()
                            .find(|arm| arm.get("type").and_then(|v| v.as_str()) == Some("array"))
                            .and_then(|arm| arm.get("items"))
                            .cloned()
                    })
            })
            .expect("workspace.boundaries array items");
        assert_keys_match(
            resolve_schema_props(&schema, &boundary_items),
            WORKSPACE_BOUNDARY_KEYS,
            "workspace.boundaries[]",
        );
        assert_keys_match(
            resolve_schema_props(&schema, &top["sandbox"]),
            SANDBOX_KEYS,
            "sandbox",
        );
        assert_keys_match(
            resolve_schema_props(&schema, &top["tidy"]),
            TIDY_KEYS,
            "tidy",
        );
        let policy = resolve_schema_props(&schema, &top["policy"]);
        assert_keys_match(policy, POLICY_KEYS, "policy");
        let add = resolve_schema_props(&schema, &top["add"]);
        assert_keys_match(add, ADD_KEYS, "add");
        let add_paths = resolve_schema_props(&schema, &add["paths"]);
        assert_keys_match(add_paths, ADD_PATHS_KEYS, "add.paths");
        let typosquat = resolve_schema_props(&schema, &policy["typosquat"]);
        assert_keys_match(typosquat, POLICY_TYPOSQUAT_KEYS, "policy.typosquat");
        let allow_items = typosquat["allow"]
            .get("items")
            .cloned()
            .or_else(|| {
                typosquat["allow"]
                    .get("anyOf")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter()
                            .find(|arm| arm.get("type").and_then(|v| v.as_str()) == Some("array"))
                            .and_then(|arm| arm.get("items"))
                            .cloned()
                    })
            })
            .expect("policy.typosquat.allow array items");
        assert_keys_match(
            resolve_schema_props(&schema, &allow_items),
            POLICY_TYPOSQUAT_ALLOW_KEYS,
            "policy.typosquat.allow[]",
        );
    }

    fn collect_schema_patterns(node: &serde_json::Value, out: &mut Vec<String>) {
        match node {
            serde_json::Value::Object(map) => {
                if let Some(p) = map.get("pattern").and_then(serde_json::Value::as_str) {
                    out.push(p.to_string());
                }
                for val in map.values() {
                    collect_schema_patterns(val, out);
                }
            }
            serde_json::Value::Array(items) => {
                for val in items {
                    collect_schema_patterns(val, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn generated_schema_patterns_are_ecma262_portable() {
        let schema = generate_schema();
        let mut patterns = Vec::new();
        collect_schema_patterns(&schema, &mut patterns);
        assert!(!patterns.is_empty());
        for pattern in patterns {
            assert!(
                !pattern.contains("(?"),
                "non-ECMA-262 regex construct in generated lpm.toml schema pattern: {pattern}"
            );
        }
    }

    #[test]
    fn validator_preserves_machine_global_opt_in_and_consumer_parser_parity() {
        let p = Path::new("lpm.toml");
        let download_err =
            parse_and_validate_project_toml_str("pm-on-fail = \"download\"\n", p).unwrap_err();
        assert!(
            download_err.to_string().contains("machine-global opt-in"),
            "{download_err}"
        );

        parse_and_validate_project_toml_str(
            "resolution-mode = \" highest \"\npm-on-fail = \" warn \"\n[workspace]\nconcurrency = \"04\"\n",
            p,
        )
        .expect("padded resolution-mode/pm-on-fail and leading-zero concurrency should pass");

        assert!(
            parse_and_validate_project_toml_str("[sandbox]\nmode = \"STRICT\"\n", p).is_err(),
            "uppercase sandbox.mode must be rejected to match SandboxModeKey::parse"
        );
        assert!(
            parse_and_validate_project_toml_str("[workspace]\nconcurrency = \"+4\"\n", p).is_err(),
            "signed concurrency string must be rejected to match parse_workspace_concurrency"
        );
        assert!(
            parse_and_validate_project_toml_str("[workspace]\nconcurrency = \" 4 \"\n", p).is_err(),
            "padded concurrency string must be rejected to match parse_workspace_concurrency"
        );
        for bad_pkg in [".invalid", "_invalid", "node_modules", "favicon.ico"] {
            assert!(
                parse_and_validate_project_toml_str(
                    &format!("[workspace.rules]\nsingletons = [\"{bad_pkg}\"]\n"),
                    p
                )
                .is_err(),
                "invalid singleton package name `{bad_pkg}` must be rejected"
            );
        }
    }

    #[test]
    fn add_paths_accepts_valid_slots_and_rejects_unsafe_or_unknown_entries() {
        let p = Path::new("lpm.toml");
        let config = parse_project_config_str(
            "[add.paths]\nui = \"src/components/ui\"\ncomponents = \"src/components\"\nhooks = \"src/hooks\"\nlib = \"src/lib\"\nutils = \"src/lib\"\nstyles = \"src/styles\"\nroot = \".\"\n",
            p,
        )
        .expect("valid [add.paths] should parse");
        let paths = config.add.unwrap().paths.unwrap();
        assert_eq!(paths.get("ui"), Some("src/components/ui"));
        assert_eq!(paths.get("root"), Some("."));
        assert_eq!(paths.get("unknown"), None);

        for invalid in [
            "[add.paths]\nunknown = \"src/other\"\n",
            "[add.paths]\nui = \"\"\n",
            "[add.paths]\nui = \"/etc/passwd\"\n",
            "[add.paths]\nui = \"../outside\"\n",
            "[add.paths]\nui = \"src\\\\ui\"\n",
            "[add.paths]\nui = \"C:/src/ui\"\n",
            "[add.paths]\nui = \"C:src/ui\"\n",
            "[add.paths]\nui = \".lpm/ui\"\n",
            "[add.paths]\nui = \".lpm\u{200C}/ui\"\n",
            "[add.paths]\nui = \".git/hooks\"\n",
            "[add.paths]\nui = \"src/ui.\"\n",
            "[add.paths]\nui = \"src/ui \"\n",
            "[add.paths]\nui = 42\n",
        ] {
            assert!(
                parse_and_validate_project_toml_str(invalid, p).is_err(),
                "expected invalid [add.paths] to fail: {invalid}"
            );
        }
    }

    #[test]
    fn package_import_method_in_lpm_toml_accepts_known_values_and_rejects_unknown_ones() {
        let p = Path::new("lpm.toml");
        for (raw, expected) in [
            ("auto", lpm_common::PackageImportMethod::Auto),
            ("hardlink", lpm_common::PackageImportMethod::Hardlink),
            ("clone", lpm_common::PackageImportMethod::Clone),
            ("copy", lpm_common::PackageImportMethod::Copy),
            (" COPY ", lpm_common::PackageImportMethod::Copy),
        ] {
            let input = format!("package-import-method = \"{raw}\"\n");
            parse_and_validate_project_toml_str(&input, p).unwrap();
            let parsed = parse_project_config_str(&input, p).unwrap();
            assert_eq!(
                parsed.package_import_method.map(|m| m.to_method()),
                Some(expected)
            );
        }

        for invalid in [
            "package-import-method = \"clone-or-copy\"\n",
            "package-import-method = \"symlink\"\n",
            "package-import-method = 123\n",
        ] {
            assert!(
                parse_and_validate_project_toml_str(invalid, p).is_err(),
                "invalid package-import-method must fail loudly: {invalid}"
            );
        }
    }
}
