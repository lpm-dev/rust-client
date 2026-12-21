//! Typed schema, strict validation, and loader for repository-level `lpm.toml`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use lpm_common::LpmError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const LPM_TOML_SCHEMA_URL: &str = "https://cli.lpm.dev/schemas/lpm.toml.json";

const TOP_LEVEL_KEYS: &[&str] = &[
    "save-prefix",
    "save-exact",
    "prefer-offline",
    "resolution-mode",
    "pm-on-fail",
    "workspace",
    "sandbox",
    "tidy",
    "policy",
];

const WORKSPACE_KEYS: &[&str] = &[
    "concurrency",
    "changed-files-ignore-pattern",
    "test-pattern",
];

const SANDBOX_KEYS: &[&str] = &["mode", "allow-degraded"];

const TIDY_KEYS: &[&str] = &["ignore-unused", "ignore-phantom", "ignore-paths"];

const POLICY_KEYS: &[&str] = &["typosquat"];

const POLICY_TYPOSQUAT_KEYS: &[&str] = &["allow"];

const POLICY_TYPOSQUAT_ALLOW_KEYS: &[&str] = &["package", "reason", "similar-to", "similar_to"];

/// Repository-level LPM CLI defaults and policy (`lpm.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProjectConfig {
    /// Default version range prefix written by `lpm install <pkg>` (`"^"`, `"~"`, or `""`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_prefix: Option<SavePrefixSetting>,
    /// Save exact versions instead of a range prefix when adding dependencies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_exact: Option<BoolOrString>,
    /// Prefer cached registry metadata before revalidating over the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_offline: Option<BoolOrString>,
    /// Default dependency resolution strategy (`"highest"` or `"lowest-direct"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_mode: Option<ResolutionModeSetting>,
    /// Action when `packageManager` or `devEngines.packageManager` names another package manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pm_on_fail: Option<ProjectPmOnFailSetting>,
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ResolutionModeSetting {
    Highest,
    LowestDirect,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectPmOnFailSetting {
    Ignore,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum BoolOrString {
    Bool(bool),
    String(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PositiveIntOrString {
    Integer(std::num::NonZeroUsize),
    String(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum StringOrStrings {
    Single(String),
    Multiple(Vec<String>),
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxModeSetting {
    Default,
    Strict,
    None,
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
    #[serde(default, alias = "similar_to", skip_serializing_if = "Option::is_none")]
    pub similar_to: Option<String>,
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
             root alongside package.json and configures save policy, workspace execution \
             defaults, sandbox posture, tidy ignores, and typosquat allowlists."
                .to_string(),
        ),
    );
    serde_json::to_value(&schema).expect("schema serializes to JSON")
}

/// Load and strictly validate a repository `lpm.toml` file.
///
/// Returns `Ok(None)` when the file does not exist.
/// Returns `Err(LpmError::Config)` when the file cannot be read, fails TOML
/// parsing, is not a top-level table, or contains unknown keys or wrong
/// section container types.
pub fn load_project_toml_table(
    path: &Path,
) -> Result<Option<toml::map::Map<String, toml::Value>>, LpmError> {
    let raw = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };
    parse_and_validate_project_toml_str(&raw, path).map(Some)
}

/// Load and strictly validate `<dir>/lpm.toml` if present.
pub fn validate_project_toml_dir(dir: &Path) -> Result<(), LpmError> {
    let _ = load_project_toml_table(&dir.join("lpm.toml"))?;
    Ok(())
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

/// Validate that every key and section shape in a repository `lpm.toml` table
/// conforms to the typed `lpm.toml` schema.
pub fn validate_project_toml_table(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<(), LpmError> {
    for (key, value) in table {
        if !TOP_LEVEL_KEYS.contains(&key.as_str()) {
            return Err(unknown_key_error(path, None, key, TOP_LEVEL_KEYS));
        }
        match key.as_str() {
            "workspace" => {
                let section = require_table(path, "workspace", value)?;
                validate_section_keys(path, "workspace", section, WORKSPACE_KEYS)?;
            }
            "sandbox" => {
                let section = require_table(path, "sandbox", value)?;
                validate_section_keys(path, "sandbox", section, SANDBOX_KEYS)?;
            }
            "tidy" => {
                let section = require_table(path, "tidy", value)?;
                validate_section_keys(path, "tidy", section, TIDY_KEYS)?;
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
                                "{}: `policy.typosquat.allow` must be an array of tables",
                                path.display()
                            ))
                        })?;
                        for (index, entry) in entries.iter().enumerate() {
                            let entry_table = entry.as_table().ok_or_else(|| {
                                LpmError::Config(format!(
                                    "{}: `policy.typosquat.allow[{index}]` must be a TOML table",
                                    path.display()
                                ))
                            })?;
                            validate_section_keys(
                                path,
                                "policy.typosquat.allow",
                                entry_table,
                                POLICY_TYPOSQUAT_ALLOW_KEYS,
                            )?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Emit a one-time deprecation warning when a workspace member directory holds
/// its own `lpm.toml` distinct from the workspace root.
pub fn warn_deprecated_member_lpm_toml(member_lpm_toml: &Path, workspace_root: &Path) {
    static WARNED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let seen = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let canonical = member_lpm_toml
        .canonicalize()
        .unwrap_or_else(|_| member_lpm_toml.to_path_buf());
    let should_warn = seen
        .lock()
        .map_or(true, |mut guard| guard.insert(canonical));
    if should_warn {
        eprintln!(
            "warning: member-level `{}` is deprecated and will be ignored in a future release; \
             move repository defaults to the workspace root `{}`.",
            member_lpm_toml.display(),
            workspace_root.join("lpm.toml").display(),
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
            "{}: `[{section}]` must be a TOML table, got {value}",
            path.display()
        ))
    })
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

fn unknown_key_error(path: &Path, section: Option<&str>, key: &str, allowed: &[&str]) -> LpmError {
    let qualified = match section {
        Some(section) => format!("{section}.{key}"),
        None => key.to_string(),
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
        "tasks" | "runtime" | "tools" | "env" | "envSchema" | "env-schema" | "services"
        | "proxy" | "tunnel" | "cert" | "publish" | "remoteCache" | "remote-cache"
        | "environments" | "vault" | "vaultSync" | "vault-sync" | "$schema" => Some(format!(
            "`{key}` belongs in `lpm.json`, not `lpm.toml`."
        )),
        "resolutionMode" => Some(
            "Use `resolution-mode` in `lpm.toml`, or `resolutionMode` under `\"lpm\"` in `package.json`."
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
        | "minimumReleaseAge"
        | "minimum-release-age"
        | "minimum-release-age-secs"
        | "minimumReleaseAgePolicy"
        | "minimum-release-age-policy"
        | "minimumReleaseAgeExclude"
        | "minimum-release-age-exclude"
        | "triageAdvisor"
        | "triage-advisor"
        | "autoInstallPeers"
        | "auto-install-peers"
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
            "`{key}` belongs in `package.json` under `\"lpm\"` (or `~/.lpm/config.toml` for machine-global defaults), not `lpm.toml`."
        )),
        "workspaces" | "members" | "packages" | "catalog" | "catalogs" | "pnpm" => Some(
            "Workspace membership and catalogs belong in `package.json` or \
             `pnpm-workspace.yaml`, not `lpm.toml`."
                .to_string(),
        ),
        "components" | "aliases" | "registry" | "source" => Some(format!(
            "`{key}` belongs in `lpm.config.json` (for `lpm add` source packages), not `lpm.toml`."
        )),
        "workspace-concurrency" => Some(
            "Use `[workspace] concurrency = ...` in `lpm.toml`, or `workspace-concurrency` in `~/.lpm/config.toml`."
                .to_string(),
        ),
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

fn nearest_key_hint(key: &str, allowed: &[&str]) -> Option<String> {
    let max_distance = if key.len() <= 6 { 2 } else { 3 };
    let mut best: Option<(&str, usize)> = None;
    for candidate in allowed {
        let distance = strsim::levenshtein(key, candidate);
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
    fn generated_schema_declares_public_id_and_denies_additional_properties() {
        let schema = generate_schema();
        assert_eq!(schema["$id"].as_str(), Some(LPM_TOML_SCHEMA_URL));
        assert_eq!(schema["title"].as_str(), Some("lpm.toml"));
        assert_eq!(schema["additionalProperties"].as_bool(), Some(false));
        let props = schema["properties"].as_object().expect("schema properties");
        for key in TOP_LEVEL_KEYS {
            assert!(props.contains_key(*key), "schema missing key `{key}`");
        }
    }
}
