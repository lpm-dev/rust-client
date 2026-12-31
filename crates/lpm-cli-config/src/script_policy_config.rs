//! `script-policy` config loader and [`ScriptPolicy`] enum.

use crate::global_config::GlobalConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Which gate to apply to lifecycle scripts during `lpm rebuild` /
/// autoBuild flows.
///
/// Wire/config format is kebab-case: `"deny"` | `"allow"` | `"triage"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptPolicy {
    /// **Default.** Every lifecycle script is blocked at install time
    /// and requires explicit `lpm approve-scripts`.
    #[default]
    Deny,
    /// Every package trusted. Install-time auto-build and `lpm rebuild`
    /// run lifecycle scripts without the triage gate.
    Allow,
    /// Four-layer tiered gate.
    Triage,
}

impl ScriptPolicy {
    /// Parse a kebab-case string. Accepts the exact wire forms
    /// (`deny` | `allow` | `triage`); anything else errors.
    pub fn parse(s: &str) -> Result<Self, ScriptPolicyParseError> {
        match s {
            "deny" => Ok(Self::Deny),
            "allow" => Ok(Self::Allow),
            "triage" => Ok(Self::Triage),
            other => Err(ScriptPolicyParseError {
                input: other.to_string(),
            }),
        }
    }

    /// Canonical kebab-case string form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
            Self::Triage => "triage",
        }
    }
}

/// Error from [`ScriptPolicy::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptPolicyParseError {
    pub input: String,
}

impl std::fmt::Display for ScriptPolicyParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid script-policy value '{}' (expected one of: deny, allow, triage)",
            self.input,
        )
    }
}

impl std::error::Error for ScriptPolicyParseError {}

/// Consolidated read of `package.json > lpm > {scriptPolicy, scripts}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptPolicyConfig {
    pub policy: Option<ScriptPolicy>,
    pub auto_build: bool,
    pub deny_all: bool,
    pub trusted_scopes: Vec<String>,
    pub triage_advisor: Option<String>,
}

impl ScriptPolicyConfig {
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_package_json(project_dir: &Path) -> Self {
        Self::try_from_package_json(project_dir).expect("valid test script configuration")
    }

    /// Read project script policy while preserving configuration I/O failures.
    pub fn try_from_package_json(project_dir: &Path) -> Result<Self, lpm_common::LpmError> {
        let pkg_json_path = project_dir.join("package.json");
        let content = match lpm_common::read_text_file_capped(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(Self::default()),
            Err(error) => return Err(error.into()),
        };
        let parsed =
            serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content))
                .map_err(|error| {
                    lpm_common::LpmError::PackageJson(format!(
                        "{}: {error}",
                        pkg_json_path.display()
                    ))
                })?;
        Self::from_package_json_value(&parsed)
    }

    pub fn from_package_json_value(
        parsed: &serde_json::Value,
    ) -> Result<Self, lpm_common::LpmError> {
        let Some(lpm) = parsed.get("lpm") else {
            return Ok(Self::default());
        };
        let lpm = lpm.as_object().ok_or_else(|| {
            lpm_common::LpmError::PackageJson("package.json > lpm must be an object".into())
        })?;
        let policy = script_config_field::<ScriptPolicy>(lpm, "scriptPolicy", "lpm")?;
        let scripts = lpm
            .get("scripts")
            .map(|value| {
                value.as_object().ok_or_else(|| {
                    lpm_common::LpmError::PackageJson(
                        "package.json > lpm > scripts must be an object".into(),
                    )
                })
            })
            .transpose()?;
        let mut config = Self {
            policy,
            triage_advisor: script_config_field(lpm, "triageAdvisor", "lpm")?,
            ..Self::default()
        };
        if let Some(scripts) = scripts {
            config.auto_build =
                script_config_field(scripts, "autoBuild", "lpm > scripts")?.unwrap_or(false);
            config.deny_all =
                script_config_field(scripts, "denyAll", "lpm > scripts")?.unwrap_or(false);
            config.trusted_scopes =
                script_config_field(scripts, "trustedScopes", "lpm > scripts")?.unwrap_or_default();
        }
        Ok(config)
    }

    /// Construct script policy config directly from an already-parsed
    /// `package.json > lpm` section without re-reading or re-parsing
    /// `package.json` from disk.
    pub fn from_lpm_config(
        lpm: Option<&lpm_workspace::LpmConfig>,
    ) -> Result<Self, lpm_common::LpmError> {
        let Some(lpm) = lpm else {
            return Ok(Self::default());
        };
        if lpm.script_policy.is_none() && lpm.triage_advisor.is_none() && lpm.scripts.is_none() {
            return Ok(Self::default());
        }
        let policy = lpm
            .script_policy
            .as_ref()
            .map(|value| {
                serde_json::from_value(value.clone()).map_err(|error| {
                    lpm_common::LpmError::PackageJson(format!(
                        "package.json > lpm > scriptPolicy: {error}"
                    ))
                })
            })
            .transpose()?;
        let triage_advisor = lpm
            .triage_advisor
            .as_ref()
            .map(|value| {
                serde_json::from_value(value.clone()).map_err(|error| {
                    lpm_common::LpmError::PackageJson(format!(
                        "package.json > lpm > triageAdvisor: {error}"
                    ))
                })
            })
            .transpose()?;
        let scripts = lpm
            .scripts
            .as_ref()
            .map(|value| {
                value.as_object().ok_or_else(|| {
                    lpm_common::LpmError::PackageJson(
                        "package.json > lpm > scripts must be an object".into(),
                    )
                })
            })
            .transpose()?;
        let mut config = Self {
            policy,
            triage_advisor,
            ..Self::default()
        };
        if let Some(scripts) = scripts {
            config.auto_build =
                script_config_field(scripts, "autoBuild", "lpm > scripts")?.unwrap_or(false);
            config.deny_all =
                script_config_field(scripts, "denyAll", "lpm > scripts")?.unwrap_or(false);
            config.trusted_scopes =
                script_config_field(scripts, "trustedScopes", "lpm > scripts")?.unwrap_or_default();
        }
        Ok(config)
    }
}

fn script_config_field<T: serde::de::DeserializeOwned>(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    parent: &str,
) -> Result<Option<T>, lpm_common::LpmError> {
    object
        .get(key)
        .map(|value| {
            serde_json::from_value(value.clone()).map_err(|error| {
                lpm_common::LpmError::PackageJson(format!(
                    "package.json > {parent} > {key}: {error}"
                ))
            })
        })
        .transpose()
}

/// Collapse the three clap-layer flags (`--policy=<val>`, `--yolo`,
/// `--triage`) into a single `Option<ScriptPolicy>` for the precedence
/// chain. Clap's `conflicts_with_all` guarantees at most one flag is set.
pub fn collapse_policy_flags(
    policy: Option<&str>,
    yolo: bool,
    triage_alias: bool,
) -> Result<Option<ScriptPolicy>, String> {
    if yolo {
        return Ok(Some(ScriptPolicy::Allow));
    }
    if triage_alias {
        return Ok(Some(ScriptPolicy::Triage));
    }
    match policy {
        None => Ok(None),
        Some(s) => ScriptPolicy::parse(s)
            .map(Some)
            .map_err(|e| format!("--policy: {e}")),
    }
}

/// Resolve the effective [`ScriptPolicy`] through the full precedence chain,
/// routing rejections to stderr notices.
pub fn resolve_script_policy(
    cli_override: Option<ScriptPolicy>,
    project_config: &ScriptPolicyConfig,
) -> ScriptPolicy {
    let resolution = resolve_script_policy_raw(cli_override, project_config);
    crate::migration_warnings::emit_rejections(&resolution);
    resolution.effective
}

/// Pure variant of [`resolve_script_policy`] that returns the full
/// [`crate::precedence::Resolution`] without emitting stderr warnings.
pub fn resolve_script_policy_raw(
    cli_override: Option<ScriptPolicy>,
    project_config: &ScriptPolicyConfig,
) -> crate::precedence::Resolution<ScriptPolicy> {
    let global = GlobalConfig::load();
    resolve_script_policy_raw_with_global(cli_override, project_config, &global)
}

pub fn resolve_script_policy_raw_with_global(
    cli_override: Option<ScriptPolicy>,
    project_config: &ScriptPolicyConfig,
    global: &GlobalConfig,
) -> crate::precedence::Resolution<ScriptPolicy> {
    let user = global
        .get_str("script-policy")
        .and_then(|s| ScriptPolicy::parse(s).ok());
    let force_security_floor = global.get_bool("force-security-floor").unwrap_or(false);
    crate::precedence::resolve_pure_policy(crate::precedence::PolicyInputs {
        cli: cli_override,
        project: project_config.policy,
        user,
        default: ScriptPolicy::default(),
        force_security_floor,
    })
}
