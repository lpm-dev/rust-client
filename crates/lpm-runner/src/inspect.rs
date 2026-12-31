//! Effective environment variable provenance and safe inspection built directly
//! on `lpm-runner`'s composition pipeline (`dotenv` + `script::environment`).

use crate::dotenv::{
    self, OverridePolicy, brokered_entry_for_platform, env_key_in_set, env_map_get,
};
use crate::lpm_json;
use crate::script::environment::{ResolvedScriptEnv, resolve_env_for_script_in_project};
use lpm_broker_client::BrokerClient;
use lpm_broker_protocol::{BindingMetadataProjection, InspectBindingsRequest};
use lpm_common::secret_mask::{
    format_brokered_context, format_generic_mask, format_hidden_display,
};
use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_env::{EnvSchema, EnvStage, EnvVarRule, EvalContext, ValidationError, is_denied_env_var};
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

/// Input parameters for inspecting the effective value and provenance of one key.
#[derive(Debug, Clone, Copy, Default)]
pub struct InspectEnvOptions<'a> {
    pub env: Option<&'a str>,
    pub stage: EnvStage,
    pub service: Option<&'a str>,
    pub script: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WinningSource {
    ProcessEnv,
    PersonalOverrideSet,
    PersonalOverrideUnset,
    ServiceEnv,
    VaultEnv,
    VaultDefaultFallback,
    DotenvFile,
    SchemaDefault,
    BrokerStandin,
    FilteredByVaultEnv,
    DeniedVar,
    Missing,
}

impl WinningSource {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::ProcessEnv => "parent shell (process.env)",
            Self::PersonalOverrideSet => "personal override (set)",
            Self::PersonalOverrideUnset => "personal override (unset)",
            Self::ServiceEnv => "service env (lpm.json)",
            Self::VaultEnv => "Vault environment",
            Self::VaultDefaultFallback => "Vault default fallback",
            Self::DotenvFile => ".env file",
            Self::SchemaDefault => "schema default (lpm.json)",
            Self::BrokerStandin => "Through LPM broker stand-in",
            Self::FilteredByVaultEnv => "filtered by tasks.<name>.vaultEnv",
            Self::DeniedVar => "blocked (denied environment variable)",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerStatus {
    Active,
    Shadowed,
    Dropped,
    Filtered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LayerPresence {
    pub source: WinningSource,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub status: LayerStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyVisibility {
    Public,
    Hidden,
    ThroughLpm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaEvaluationStatus {
    Valid,
    Invalid,
    Undeclared,
    NotChecked,
    NotEvaluatedThroughLpm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaRuleInspection {
    pub declared: bool,
    pub required: bool,
    pub secret: bool,
    pub client: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub has_default: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<String>,
    pub evaluation: SchemaEvaluationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation_note: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerMetadataStatus {
    Authoritative,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokeredMirrorSummary {
    pub binding_id: String,
    pub generation: u64,
    pub kind: String,
    pub label: String,
    pub hidden_form: String,
    pub placeholder_shape: String,
    pub context: String,
    pub metadata_status: BrokerMetadataStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placements_summary: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_policy_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_admin_class: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokerSuggestionSummary {
    pub preset_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultEnvFilterSource {
    TaskVaultEnv,
    StrictClosure,
    TaskAndStrictClosure,
}

impl VaultEnvFilterSource {
    pub fn allowlist_label(self) -> &'static str {
        match self {
            Self::TaskVaultEnv => "Task vaultEnv:",
            Self::StrictClosure => "Strict closure:",
            Self::TaskAndStrictClosure => "Task vaultEnv + strictClosure:",
        }
    }

    pub fn filtered_winner_label(self) -> &'static str {
        match self {
            Self::TaskVaultEnv => "filtered by tasks.<name>.vaultEnv",
            Self::StrictClosure => "filtered by envSchema.strictClosure",
            Self::TaskAndStrictClosure => {
                "filtered by tasks.<name>.vaultEnv and envSchema.strictClosure"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectKeyResult {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub canonical_env: String,
    pub resolution_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winning_env: Option<String>,
    pub winning_source: WinningSource,
    pub visibility: KeyVisibility,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_explanation: Option<String>,
    pub override_unset_passthrough: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_unset_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_env_allowlist: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_env_filter_source: Option<VaultEnvFilterSource>,
    pub layers: Vec<LayerPresence>,
    pub schema: SchemaRuleInspection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brokered: Option<BrokeredMirrorSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker_request: Option<crate::broker_requests::BrokerRequestInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker_suggestion: Option<BrokerSuggestionSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_url: Option<String>,
}

/// Validates `(vault_id, env, key)` strictly and builds a safe `lpm-vault://`
/// navigation URL containing only validated identifiers — never filesystem
/// paths, secrets, or extra parameters.
pub fn build_vault_open_url(vault_id: &str, env: &str, key: &str) -> Result<String, String> {
    if !is_valid_vault_id(vault_id) {
        return Err("invalid vault identifier for LPM Vault link".to_owned());
    }
    lpm_env::resolver::validate_env_name(env)?;
    if !lpm_env::is_valid_env_var_name(key) {
        return Err(format!("invalid environment variable name '{key}'"));
    }
    Ok(format!(
        "lpm-vault://open?vault={}&env={}&key={}",
        percent_encode_unreserved(vault_id),
        percent_encode_unreserved(env),
        percent_encode_unreserved(key),
    ))
}

fn is_valid_vault_id(vault_id: &str) -> bool {
    !vault_id.is_empty()
        && vault_id.len() <= 128
        && vault_id != "."
        && vault_id != ".."
        && vault_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn percent_encode_unreserved(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// Inspects the effective value and layer provenance for `key` using the exact
/// same composition pipeline as `lpm run`.
pub fn inspect_project_env_key(
    project_dir: &Path,
    key: &str,
    options: InspectEnvOptions<'_>,
) -> Result<InspectKeyResult, LpmError> {
    if !lpm_env::is_valid_env_var_name(key) {
        let safe_key = sanitize_terminal_inline(key.split('=').next().unwrap_or(key));
        return Err(LpmError::EnvValidation(format!(
            "invalid environment variable name '{safe_key}'"
        )));
    }
    let config = lpm_json::read_lpm_json_with_workspace_env_contract(project_dir)
        .map_err(LpmError::EnvValidation)?;
    let ResolvedScriptEnv {
        resolved,
        source: resolution_source,
        vault_env,
        ..
    } = resolve_env_for_script_in_project(
        options.script.is_none().then_some(project_dir),
        options.script,
        options.env,
        config.as_ref(),
    )?;

    let canonical_env = resolved.canonical.clone();
    let alias = resolved.alias.clone();
    let requested_env = options.env.map(ToOwned::to_owned).or_else(|| alias.clone());
    let load_mode = dotenv::resolved_load_mode(&resolved);
    let file_path = resolved.file_path.as_deref();

    let (layers, dotenv_file_label) = dotenv::load_project_env_layers_for_inspect(
        project_dir,
        load_mode,
        requested_env.as_deref(),
        file_path,
        config.as_ref(),
        OverridePolicy::Apply,
        vault_env,
        key,
    )?;

    let values_env = layers.values_environment().to_owned();
    let requested_vault_env = layers.requested_environment().to_owned();
    let fell_back_to_default = values_env != requested_vault_env;

    let raw_vault_has_key = layers
        .raw_vault_read()
        .is_some_and(|raw| env_map_get(&raw.values, key).is_some());
    let raw_override_set = layers
        .raw_vault_read()
        .is_some_and(|raw| env_map_get(&raw.overrides.set, key).is_some());
    let raw_override_unset = layers
        .raw_vault_read()
        .is_some_and(|raw| raw.overrides.unset.iter().any(|k| keys_match(k, key)));

    let mut post_filter_vault_value = env_map_get(layers.vault_values(), key)
        .cloned()
        .map(zeroize::Zeroizing::new);
    let mut post_filter_override_set = env_map_get(&layers.overrides().set, key)
        .cloned()
        .map(zeroize::Zeroizing::new);
    let post_filter_override_unset = layers.overrides().unset.iter().any(|k| keys_match(k, key));
    let stripped_by_vault_env = layers
        .stripped_vault_keys()
        .iter()
        .any(|k| keys_match(k, key));
    let strict_closure_active = config
        .as_ref()
        .and_then(|c| c.env_schema.as_ref())
        .is_some_and(|s| s.strict_closure);
    let vault_env_filter_source = if stripped_by_vault_env {
        let excluded_by_task =
            vault_env.is_some_and(|allow| !allow.iter().any(|k| keys_match(k, key)));
        let excluded_by_strict = strict_closure_active
            && config
                .as_ref()
                .and_then(|c| c.env_schema.as_ref())
                .is_some_and(|s| !s.vars.keys().any(|k| keys_match(k, key)));
        match (excluded_by_task, excluded_by_strict) {
            (true, true) => Some(VaultEnvFilterSource::TaskAndStrictClosure),
            (true, false) => Some(VaultEnvFilterSource::TaskVaultEnv),
            (false, true) => Some(VaultEnvFilterSource::StrictClosure),
            (false, false) => None,
        }
    } else {
        match (vault_env.is_some(), strict_closure_active) {
            (true, true) => Some(VaultEnvFilterSource::TaskAndStrictClosure),
            (true, false) => Some(VaultEnvFilterSource::TaskVaultEnv),
            (false, true) => Some(VaultEnvFilterSource::StrictClosure),
            (false, false) => None,
        }
    };
    let effective_vault_env_allowlist = layers
        .vault_env_allowlist()
        .map(|slice| slice.to_vec())
        .or_else(|| vault_env.map(|slice| slice.to_vec()));

    let active_broker_lookup =
        lookup_brokered_for_env(layers.brokered(), &requested_vault_env, &values_env, key)?;

    let service_env_value: Option<String> = options.service.and_then(|service_name| {
        config
            .as_ref()
            .and_then(|c| c.services.get(service_name))
            .and_then(|svc| env_map_get(&svc.env, key).cloned())
    });
    let process_env_value = read_inherited_process_env(key).map(zeroize::Zeroizing::new);

    let raw_cloudflare_zone_id = layers
        .raw_vault_read()
        .and_then(|raw| env_map_get(&raw.values, "CLOUDFLARE_ZONE_ID").cloned())
        .or_else(|| env_map_get(layers.vault_values(), "CLOUDFLARE_ZONE_ID").cloned())
        .map(zeroize::Zeroizing::new);

    let mut child = layers.compose(config.as_ref(), options.service)?;
    let schema_ref = config.as_ref().and_then(|c| c.env_schema.as_ref());
    let validator = schema_ref.map(lpm_env::EnvValidator::new);
    let eval_context = EvalContext {
        environment: &canonical_env,
        stage: options.stage,
        service: options.service,
    };

    let schema_entry = schema_ref.and_then(|s| {
        s.vars.get_key_value(key).or_else(|| {
            if cfg!(windows) {
                s.vars.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))
            } else {
                None
            }
        })
    });
    let schema_key = schema_entry.map_or(key, |(k, _)| k.as_str());
    let schema_rule = schema_entry.map(|(_, r)| r);

    // Determine whether a broker stand-in is active before evaluating schema rules
    // so Through LPM credentials are never re-evaluated against `lpm.json`.
    let active_broker = if !is_denied_env_var(key) && !stripped_by_vault_env {
        active_broker_lookup.clone()
    } else {
        None
    };

    let mut key_schema_problems: Vec<String> = Vec::new();
    let schema_default_value = if active_broker.is_none() {
        let before_eval_was_empty = env_map_get(child.vars(), key).map(String::is_empty);
        let verdict = child.evaluate(validator.as_ref(), eval_context)?;
        for err in &verdict.errors {
            if error_mentions_key(err, key) {
                key_schema_problems.push(err.format_without_value());
            }
        }
        let after_eval_val = env_map_get(child.vars(), key);
        match (before_eval_was_empty, after_eval_val) {
            (None, Some(after)) => {
                // Applied if stripped by vaultEnv, process.env was absent, or "" was replaced.
                if stripped_by_vault_env
                    || process_env_value.as_deref().map(String::as_str) != Some(after.as_str())
                {
                    Some(after.clone())
                } else {
                    None
                }
            }
            (Some(true), Some(after)) if !after.is_empty() => Some(after.clone()),
            _ => None,
        }
    } else {
        None
    };

    let schema_has_default = schema_rule.is_some_and(|rule| {
        rule.default.is_some()
            || rule
                .defaults_in
                .iter()
                .any(|entry| entry.when.matches(eval_context))
    });

    let mut winning_env: Option<String> = None;
    let mut fallback_explanation: Option<String> = None;
    let mut override_unset_passthrough = false;
    let mut override_unset_note: Option<String> = None;

    let (winning_source, mut raw_effective_value): (WinningSource, Option<String>) =
        if is_denied_env_var(key) {
            (WinningSource::DeniedVar, None)
        } else if let Some((broker_env, _)) = &active_broker {
            winning_env = Some(broker_env.clone());
            if broker_env != &requested_vault_env {
                fallback_explanation = Some(format!(
                    "environment '{requested_vault_env}' has no stored Vault values or bindings, so LPM fell back to '{broker_env}' for the whole environment"
                ));
            }
            (WinningSource::BrokerStandin, None)
        } else if let Some(mut val) = post_filter_override_set.take() {
            if val.is_empty()
                && let Some(default_val) = schema_default_value
            {
                (WinningSource::SchemaDefault, Some(default_val))
            } else {
                winning_env = Some(requested_vault_env.clone());
                (
                    WinningSource::PersonalOverrideSet,
                    Some(std::mem::take(&mut *val)),
                )
            }
        } else if let Some(val) = service_env_value.clone() {
            if post_filter_override_unset {
                if !stripped_by_vault_env && let Some(proc_val) = process_env_value.as_deref() {
                    if proc_val.is_empty()
                        && let Some(default_val) = schema_default_value
                    {
                        override_unset_note = Some(
                            "personal override unset dropped project and Vault values; schema default supplies the effective value"
                                .to_owned(),
                        );
                        (WinningSource::SchemaDefault, Some(default_val))
                    } else {
                        override_unset_passthrough = true;
                        override_unset_note = Some(
                            "personal override unset dropped project and Vault values, but the inherited shell environment variable still reaches the child process"
                                .to_owned(),
                        );
                        (WinningSource::ProcessEnv, Some(proc_val.to_owned()))
                    }
                } else if let Some(default_val) = schema_default_value {
                    override_unset_note = Some(
                        "personal override unset dropped project and Vault values; schema default supplies the effective value"
                            .to_owned(),
                    );
                    (WinningSource::SchemaDefault, Some(default_val))
                } else {
                    winning_env = Some(requested_vault_env.clone());
                    override_unset_note = Some(
                        "personal override unset removes project and Vault values on this machine"
                            .to_owned(),
                    );
                    (WinningSource::PersonalOverrideUnset, None)
                }
            } else if val.is_empty()
                && let Some(default_val) = schema_default_value
            {
                (WinningSource::SchemaDefault, Some(default_val))
            } else {
                winning_env = Some(requested_vault_env.clone());
                (WinningSource::ServiceEnv, Some(val))
            }
        } else if stripped_by_vault_env && schema_default_value.is_none() {
            (WinningSource::FilteredByVaultEnv, None)
        } else if post_filter_override_unset {
            winning_env = Some(requested_vault_env.clone());
            if !stripped_by_vault_env && let Some(val) = process_env_value.as_deref() {
                if val.is_empty()
                    && let Some(default_val) = schema_default_value
                {
                    override_unset_note = Some(
                        "personal override unset dropped project and Vault values; schema default supplies the effective value"
                            .to_owned(),
                    );
                    winning_env = None;
                    (WinningSource::SchemaDefault, Some(default_val))
                } else {
                    override_unset_passthrough = true;
                    override_unset_note = Some(
                        "personal override unset dropped project and Vault values, but the inherited shell environment variable still reaches the child process"
                            .to_owned(),
                    );
                    winning_env = None;
                    (WinningSource::ProcessEnv, Some(val.to_owned()))
                }
            } else if let Some(val) = schema_default_value {
                override_unset_note = Some(
                    "personal override unset dropped project and Vault values; schema default supplies the effective value"
                        .to_owned(),
                );
                winning_env = None;
                (WinningSource::SchemaDefault, Some(val))
            } else {
                override_unset_note = Some(
                    "personal override unset removes project and Vault values on this machine"
                        .to_owned(),
                );
                (WinningSource::PersonalOverrideUnset, None)
            }
        } else if let Some(mut val) = post_filter_vault_value.take() {
            if val.is_empty()
                && let Some(default_val) = schema_default_value
            {
                (WinningSource::SchemaDefault, Some(default_val))
            } else {
                winning_env = Some(values_env.clone());
                if fell_back_to_default {
                    fallback_explanation = Some(format!(
                        "environment '{requested_vault_env}' has no stored Vault values or bindings, so LPM fell back to '{values_env}' for the whole environment"
                    ));
                    (
                        WinningSource::VaultDefaultFallback,
                        Some(std::mem::take(&mut *val)),
                    )
                } else {
                    (WinningSource::VaultEnv, Some(std::mem::take(&mut *val)))
                }
            }
        } else if !stripped_by_vault_env && let Some(val) = process_env_value.as_deref() {
            if val.is_empty()
                && let Some(default_val) = schema_default_value
            {
                (WinningSource::SchemaDefault, Some(default_val))
            } else {
                // Inherited process.env takes precedence over `.env` files in `lpm run`.
                (WinningSource::ProcessEnv, Some(val.to_owned()))
            }
        } else if dotenv_file_label.is_some()
            && let Some(val) = env_map_get(child.vars(), key).cloned()
        {
            if let Some(default_val) = schema_default_value {
                (WinningSource::SchemaDefault, Some(default_val))
            } else {
                winning_env = Some(requested_vault_env.clone());
                (WinningSource::DotenvFile, Some(val))
            }
        } else if let Some(val) = schema_default_value {
            (WinningSource::SchemaDefault, Some(val))
        } else {
            (WinningSource::Missing, None)
        };

    // Build ordered layer presence list (highest precedence first; labels only).
    let mut layer_list: Vec<LayerPresence> = Vec::new();
    if let Some((broker_env, _)) = &active_broker_lookup {
        let status = if winning_source == WinningSource::BrokerStandin {
            LayerStatus::Active
        } else if stripped_by_vault_env {
            LayerStatus::Filtered
        } else {
            LayerStatus::Dropped
        };
        layer_list.push(LayerPresence {
            source: WinningSource::BrokerStandin,
            label: format!("Through LPM binding ({broker_env})"),
            environment: Some(broker_env.clone()),
            status,
        });
    }
    if raw_override_set {
        let status = if winning_source == WinningSource::PersonalOverrideSet {
            LayerStatus::Active
        } else if stripped_by_vault_env {
            LayerStatus::Filtered
        } else {
            LayerStatus::Shadowed
        };
        layer_list.push(LayerPresence {
            source: WinningSource::PersonalOverrideSet,
            label: format!("personal override set ({requested_vault_env})"),
            environment: Some(requested_vault_env.clone()),
            status,
        });
    }
    if raw_override_unset {
        let status = if winning_source == WinningSource::PersonalOverrideUnset {
            LayerStatus::Active
        } else if stripped_by_vault_env {
            LayerStatus::Filtered
        } else if override_unset_passthrough {
            LayerStatus::Active
        } else {
            LayerStatus::Shadowed
        };
        layer_list.push(LayerPresence {
            source: WinningSource::PersonalOverrideUnset,
            label: format!("personal override unset ({requested_vault_env})"),
            environment: Some(requested_vault_env.clone()),
            status,
        });
    }
    if service_env_value.is_some() {
        let status = if winning_source == WinningSource::ServiceEnv {
            LayerStatus::Active
        } else if post_filter_override_unset {
            LayerStatus::Dropped
        } else {
            LayerStatus::Shadowed
        };
        let service_label = options.service.map_or_else(
            || "service env (lpm.json)".to_owned(),
            |s| format!("service '{s}' env (lpm.json)"),
        );
        layer_list.push(LayerPresence {
            source: WinningSource::ServiceEnv,
            label: service_label,
            environment: Some(requested_vault_env.clone()),
            status,
        });
    }
    if raw_vault_has_key {
        let src = if fell_back_to_default {
            WinningSource::VaultDefaultFallback
        } else {
            WinningSource::VaultEnv
        };
        let status = if winning_source == src {
            LayerStatus::Active
        } else if stripped_by_vault_env {
            LayerStatus::Filtered
        } else if post_filter_override_unset {
            LayerStatus::Dropped
        } else {
            LayerStatus::Shadowed
        };
        let label = if fell_back_to_default {
            format!("Vault ({values_env} fallback)")
        } else {
            format!("Vault ({values_env})")
        };
        layer_list.push(LayerPresence {
            source: src,
            label,
            environment: Some(values_env.clone()),
            status,
        });
    }
    if process_env_value.is_some() {
        let status = if winning_source == WinningSource::ProcessEnv {
            LayerStatus::Active
        } else if stripped_by_vault_env {
            LayerStatus::Filtered
        } else {
            LayerStatus::Shadowed
        };
        layer_list.push(LayerPresence {
            source: WinningSource::ProcessEnv,
            label: "parent shell (process.env)".to_owned(),
            environment: None,
            status,
        });
    }
    if let Some(file_label) = dotenv_file_label {
        let status = if winning_source == WinningSource::DotenvFile {
            LayerStatus::Active
        } else if stripped_by_vault_env {
            LayerStatus::Filtered
        } else if post_filter_override_unset {
            LayerStatus::Dropped
        } else {
            LayerStatus::Shadowed
        };
        layer_list.push(LayerPresence {
            source: WinningSource::DotenvFile,
            label: file_label,
            environment: Some(requested_vault_env.clone()),
            status,
        });
    }
    if schema_has_default {
        let status = if winning_source == WinningSource::SchemaDefault {
            LayerStatus::Active
        } else {
            LayerStatus::Shadowed
        };
        layer_list.push(LayerPresence {
            source: WinningSource::SchemaDefault,
            label: "schema default (lpm.json)".to_owned(),
            environment: None,
            status,
        });
    }

    let vault_id = config
        .as_ref()
        .and_then(|c| c.vault.clone())
        .or_else(|| lpm_vault::linked_vault_id(project_dir).ok().flatten());

    let fail_closed = matches!(
        child.protection(),
        lpm_vault::EffectiveProtection::FailClosed { .. }
    );
    let schema_secret = schema_rule.is_some_and(|r| r.secret);
    let (visibility, display_value, brokered_summary) = if let Some((broker_env, entry)) =
        active_broker
    {
        let authoritative = vault_id.as_deref().and_then(|vid| {
            query_authoritative_binding_metadata(
                vid,
                &broker_env,
                key,
                &entry.binding_id,
                entry.generation,
            )
        });
        let (
            metadata_status,
            preset_id,
            state,
            held_reason,
            hosts,
            placements_summary,
            path_policy_summary,
            is_admin_class,
            effective_label,
            effective_hidden_form,
            effective_generation,
        ) = if let Some(auth) = authoritative {
            (
                BrokerMetadataStatus::Authoritative,
                auth.preset_id
                    .as_deref()
                    .map(|p| sanitize_terminal_inline(p).into_owned()),
                Some(sanitize_terminal_inline(&auth.state).into_owned()),
                auth.held_reason
                    .as_deref()
                    .map(|r| sanitize_terminal_inline(r).into_owned()),
                Some(
                    auth.hosts
                        .iter()
                        .take(64)
                        .map(|h| sanitize_terminal_inline(h).into_owned())
                        .collect(),
                ),
                Some(
                    auth.placements_summary
                        .iter()
                        .take(32)
                        .map(|p| sanitize_terminal_inline(p).into_owned())
                        .collect(),
                ),
                Some(sanitize_terminal_inline(&auth.path_policy_summary).into_owned()),
                Some(auth.is_admin_class),
                if keys_match(&auth.key, key) {
                    sanitize_terminal_inline(&auth.label).into_owned()
                } else {
                    sanitize_terminal_inline(&entry.label).into_owned()
                },
                if keys_match(&auth.key, key) {
                    sanitize_terminal_inline(&auth.hidden_form).into_owned()
                } else {
                    sanitize_terminal_inline(&entry.hidden_form).into_owned()
                },
                auth.generation,
            )
        } else {
            (
                BrokerMetadataStatus::Unavailable,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                sanitize_terminal_inline(&entry.label).into_owned(),
                sanitize_terminal_inline(&entry.hidden_form).into_owned(),
                entry.generation,
            )
        };
        let context = format_brokered_context(&effective_label);
        let summary = BrokeredMirrorSummary {
            binding_id: entry.binding_id.clone(),
            generation: effective_generation,
            kind: entry.kind.clone(),
            label: effective_label,
            hidden_form: effective_hidden_form.clone(),
            placeholder_shape: entry.placeholder_shape,
            context,
            metadata_status,
            preset_id,
            state,
            held_reason,
            hosts,
            placements_summary,
            path_policy_summary,
            is_admin_class,
        };
        (
            KeyVisibility::ThroughLpm,
            Some(effective_hidden_form),
            Some(summary),
        )
    } else if fail_closed || schema_secret {
        let masked = raw_effective_value.as_deref().map(|val| {
            if fail_closed {
                format_generic_mask(key)
            } else {
                format_hidden_display(key, val)
            }
        });
        (KeyVisibility::Hidden, masked, None)
    } else if child.protection().is_protected() {
        let is_hidden = raw_effective_value.as_deref().map_or_else(
            || env_key_in_set(child.hidden_keys(), key),
            |v| child.is_value_hidden(key, v) || value_looks_secret(v),
        );
        if is_hidden {
            let masked = raw_effective_value
                .as_deref()
                .map(|val| format_hidden_display(key, val));
            (KeyVisibility::Hidden, masked, None)
        } else {
            (KeyVisibility::Public, raw_effective_value.take(), None)
        }
    } else if let Some(raw_val) = raw_effective_value.as_deref()
        && unprotected_value_is_hidden(schema_key, schema_rule, schema_ref, winning_source, raw_val)
    {
        (KeyVisibility::Hidden, Some(format_generic_mask(key)), None)
    } else {
        (KeyVisibility::Public, raw_effective_value.take(), None)
    };
    if let Some(mut hidden_val) = raw_effective_value {
        use zeroize::Zeroize as _;
        hidden_val.zeroize();
    }

    let present = matches!(
        winning_source,
        WinningSource::ProcessEnv
            | WinningSource::PersonalOverrideSet
            | WinningSource::ServiceEnv
            | WinningSource::VaultEnv
            | WinningSource::VaultDefaultFallback
            | WinningSource::DotenvFile
            | WinningSource::SchemaDefault
            | WinningSource::BrokerStandin
    );

    let key_enforced_by_vault_env = !stripped_by_vault_env
        && vault_env.is_none_or(|allowed| allowed.iter().any(|k| keys_match(k, schema_key)));
    let effective_required = key_enforced_by_vault_env
        && validator.as_ref().is_some_and(|v| {
            let is_brokered = |k: &str| {
                let stripped = child.stripped_vault_keys().iter().any(|s| keys_match(s, k));
                !stripped
                    && lookup_brokered_for_env(
                        child.brokered(),
                        &requested_vault_env,
                        &values_env,
                        k,
                    )
                    .ok()
                    .flatten()
                    .is_some()
            };
            if let Some(cond_var) = schema_rule
                .and_then(|r| r.required_when.as_ref())
                .map(lpm_env::RequiredWhen::variable)
                && env_map_get(child.vars(), cond_var).is_none()
                && !child
                    .stripped_vault_keys()
                    .iter()
                    .any(|s| keys_match(s, cond_var))
                && !crate::shell::inherited_env_is_stripped(cond_var)
                && !lpm_vault::override_marker::names_the_marker(std::ffi::OsStr::new(cond_var))
                && let Ok(inherited_val) = std::env::var(cond_var)
            {
                let mut cond_map = std::collections::HashMap::with_capacity(1);
                cond_map.insert(cond_var.to_owned(), inherited_val);
                let required =
                    v.is_key_effectively_required(schema_key, &cond_map, eval_context, is_brokered);
                for value in cond_map.values_mut() {
                    use zeroize::Zeroize as _;
                    value.zeroize();
                }
                required
            } else {
                v.is_key_effectively_required(schema_key, child.vars(), eval_context, is_brokered)
            }
        });

    let schema_inspection = build_schema_inspection(
        schema_ref,
        schema_rule,
        eval_context,
        effective_required,
        visibility == KeyVisibility::ThroughLpm,
        key_schema_problems,
    );

    let public_cloudflare_zone_id: Option<String> = {
        const ZONE_KEY: &str = "CLOUDFLARE_ZONE_ID";
        let is_zone_brokered = lookup_brokered_for_env(
            child.brokered(),
            &requested_vault_env,
            &values_env,
            ZONE_KEY,
        )
        .ok()
        .flatten()
        .is_some();
        if is_zone_brokered {
            None
        } else {
            raw_cloudflare_zone_id
                .as_deref()
                .map(String::as_str)
                .filter(|v| !v.is_empty())
                .and_then(|val| {
                    let is_public =
                        match child.protection() {
                            lpm_vault::EffectiveProtection::Protected(record) => {
                                record.public.get(&values_env).is_some_and(|keys| {
                                    keys.iter().any(|k| keys_match(k, ZONE_KEY))
                                }) && !child.is_value_hidden(ZONE_KEY, val)
                                    && !value_looks_secret(val)
                            }
                            lpm_vault::EffectiveProtection::FailClosed { .. } => false,
                            lpm_vault::EffectiveProtection::Unprotected => {
                                let rule = schema_ref.and_then(|s| s.vars.get(ZONE_KEY));
                                rule.is_none_or(|r| !r.secret) && !value_looks_secret(val)
                            }
                        };
                    is_public.then(|| val.to_owned())
                })
        }
    };

    let broker_request = config.as_ref().and_then(|c| {
        crate::broker_requests::evaluate_broker_request(
            c,
            &canonical_env,
            schema_key,
            public_cloudflare_zone_id.as_deref(),
            brokered_summary.as_ref(),
        )
    });

    let broker_suggestion = if visibility != KeyVisibility::ThroughLpm {
        config
            .as_ref()
            .and_then(|c| {
                c.broker_suggestions
                    .get(schema_key)
                    .or_else(|| c.broker_suggestions.get(key))
            })
            .map(|s| BrokerSuggestionSummary {
                preset_id: s.preset_id.clone(),
                action: s.action.clone(),
                reason: s
                    .reason
                    .as_deref()
                    .map(|r| sanitize_terminal_inline(r).into_owned()),
                source: "lpm.json".to_owned(),
            })
    } else {
        None
    };

    let target_env_for_link = winning_env.as_deref().unwrap_or(&canonical_env);
    let vault_url = vault_id
        .as_deref()
        .and_then(|id| build_vault_open_url(id, target_env_for_link, key).ok());

    Ok(InspectKeyResult {
        key: key.to_owned(),
        requested_env,
        alias,
        canonical_env,
        resolution_source: resolution_source.to_owned(),
        winning_env,
        winning_source,
        visibility,
        present,
        value: display_value,
        fallback_explanation,
        override_unset_passthrough,
        override_unset_note,
        vault_env_allowlist: effective_vault_env_allowlist,
        vault_env_filter_source,
        layers: layer_list,
        schema: schema_inspection,
        brokered: brokered_summary,
        broker_request,
        broker_suggestion,
        vault_id,
        vault_url,
    })
}

fn query_authoritative_binding_metadata(
    vault_id: &str,
    environment: &str,
    key: &str,
    expected_binding_id: &str,
    expected_generation: u64,
) -> Option<BindingMetadataProjection> {
    let home = lpm_vault::home_scope_for_current_process().ok()?;
    let request = InspectBindingsRequest {
        home,
        vault_id: vault_id.to_owned(),
        environment: environment.to_owned(),
        key: Some(key.to_owned()),
    };
    let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"))
        .with_hello_timeouts(Duration::from_millis(1500), Duration::from_millis(1500))
        .with_request_timeout(Duration::from_secs(3));
    let response = client.inspect_bindings(&request).ok()?;
    if !response.ok {
        return None;
    }
    response.bindings.into_iter().find(|b| {
        b.environment == environment
            && b.binding_id == expected_binding_id
            && b.generation == expected_generation
    })
}

fn unprotected_value_is_hidden(
    canonical_key: &str,
    schema_rule: Option<&lpm_env::EnvVarRule>,
    schema: Option<&lpm_env::EnvSchema>,
    winning_source: WinningSource,
    value: &str,
) -> bool {
    if value_looks_secret(value) {
        return true;
    }
    if winning_source == WinningSource::SchemaDefault {
        return false;
    }
    if schema_rule.is_some_and(|r| r.client)
        || schema.is_some_and(|s| s.has_client_prefix(canonical_key))
        || lpm_env::EnvSchema::has_framework_client_prefix(canonical_key)
    {
        return false;
    }
    let Some(_) = schema_rule else {
        return true;
    };
    key_name_looks_secret(canonical_key)
}

fn key_name_looks_secret(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper.contains("PUBLIC") || upper.contains("PUBLISHABLE") {
        return false;
    }
    if matches!(
        upper.as_str(),
        "DATABASE_URL"
            | "POSTGRES_URL"
            | "POSTGRESQL_URL"
            | "MYSQL_URL"
            | "REDIS_URL"
            | "MONGO_URL"
            | "MONGODB_URL"
            | "CONNECTION_STRING"
            | "CONN_STR"
    ) || upper.ends_with("_DATABASE_URL")
        || upper.ends_with("_POSTGRES_URL")
        || upper.ends_with("_POSTGRESQL_URL")
        || upper.ends_with("_MYSQL_URL")
        || upper.ends_with("_REDIS_URL")
        || upper.ends_with("_MONGO_URL")
        || upper.ends_with("_MONGODB_URL")
        || upper.ends_with("_CONNECTION_STRING")
    {
        return true;
    }
    upper.split('_').any(|segment| {
        matches!(
            segment,
            "SECRET"
                | "SECRETS"
                | "TOKEN"
                | "TOKENS"
                | "PASSWORD"
                | "PASSWD"
                | "PWD"
                | "KEY"
                | "KEYS"
                | "PRIVATE"
                | "CREDENTIAL"
                | "CREDENTIALS"
                | "AUTH"
                | "BEARER"
                | "JWT"
                | "SIGNING"
                | "ENCRYPTION"
                | "COOKIE"
                | "WEBHOOK"
                | "DSN"
                | "PASSPHRASE"
                | "PEM"
                | "CERT"
                | "CERTIFICATE"
        )
    })
}

fn value_looks_secret(value: &str) -> bool {
    let trimmed = value.trim_matches(|c: char| c.is_whitespace() || c.is_control());
    if lpm_common::secret_mask::known_key_prefix(trimmed).is_some() || value.contains("-----BEGIN ")
    {
        return true;
    }
    if let Some(scheme_end) = value.find("://") {
        let after_scheme = &value[scheme_end + 3..];
        let auth_end = after_scheme
            .find(['/', '?', '#', '\\'])
            .unwrap_or(after_scheme.len());
        if after_scheme[..auth_end].contains('@') {
            return true;
        }
    }
    false
}

fn lookup_brokered_for_env(
    brokered: &lpm_vault::EffectiveBrokered,
    requested_env: &str,
    values_env: &str,
    key: &str,
) -> Result<Option<(String, lpm_vault::BrokeredKeyEntry)>, LpmError> {
    match brokered_entry_for_platform(brokered, requested_env, key) {
        Ok(Some(entry)) => return Ok(Some((requested_env.to_owned(), entry.clone()))),
        Ok(None) => {}
        Err(reason) => {
            return Err(LpmError::Env(format!(
                "Could not read Through LPM binding mirror: {reason}"
            )));
        }
    }
    if values_env != requested_env {
        match brokered_entry_for_platform(brokered, values_env, key) {
            Ok(Some(entry)) => return Ok(Some((values_env.to_owned(), entry.clone()))),
            Ok(None) => {}
            Err(reason) => {
                return Err(LpmError::Env(format!(
                    "Could not read Through LPM binding mirror: {reason}"
                )));
            }
        }
    }
    Ok(None)
}

fn build_schema_inspection(
    schema: Option<&EnvSchema>,
    rule: Option<&EnvVarRule>,
    context: EvalContext<'_>,
    effective_required: bool,
    is_through_lpm: bool,
    problems: Vec<String>,
) -> SchemaRuleInspection {
    let Some(rule) = rule else {
        return SchemaRuleInspection {
            declared: false,
            required: false,
            secret: false,
            client: false,
            format: None,
            description: None,
            has_default: false,
            constraints: Vec::new(),
            evaluation: if is_through_lpm {
                SchemaEvaluationStatus::NotEvaluatedThroughLpm
            } else if schema.is_some() {
                SchemaEvaluationStatus::Undeclared
            } else {
                SchemaEvaluationStatus::NotChecked
            },
            evaluation_note: is_through_lpm.then(|| "not evaluated (Through LPM)".to_owned()),
            problems: Vec::new(),
        };
    };

    let required = effective_required;
    let has_default = rule.default.is_some()
        || rule
            .defaults_in
            .iter()
            .any(|entry| entry.when.matches(context));
    let mut constraints = Vec::new();
    if let Some(min) = rule.min {
        constraints.push(format!("min: {min}"));
    }
    if let Some(max) = rule.max {
        constraints.push(format!("max: {max}"));
    }
    if let Some(min_len) = rule.min_length {
        constraints.push(format!("minLength: {min_len}"));
    }
    if let Some(max_len) = rule.max_length {
        constraints.push(format!("maxLength: {max_len}"));
    }
    if let Some(values) = &rule.enum_values {
        constraints.push(format!("enum: [{}]", values.join(", ")));
    }
    if let Some(protocols) = &rule.protocols {
        constraints.push(format!("protocols: [{}]", protocols.join(", ")));
    }
    if let Some(pattern) = &rule.pattern {
        constraints.push(format!("pattern: {pattern}"));
    }

    let (evaluation, evaluation_note, reported_problems) = if is_through_lpm {
        (
            SchemaEvaluationStatus::NotEvaluatedThroughLpm,
            Some("not evaluated (Through LPM)".to_owned()),
            Vec::new(),
        )
    } else if problems.is_empty() {
        (SchemaEvaluationStatus::Valid, None, Vec::new())
    } else {
        (SchemaEvaluationStatus::Invalid, None, problems)
    };

    SchemaRuleInspection {
        declared: true,
        required,
        secret: rule.secret,
        client: rule.client,
        format: rule.format.as_ref().map(|f| f.to_string()),
        description: rule
            .description
            .as_deref()
            .map(|d| sanitize_terminal_inline(d).into_owned()),
        has_default,
        constraints,
        evaluation,
        evaluation_note,
        problems: reported_problems,
    }
}

fn error_mentions_key(err: &ValidationError, key: &str) -> bool {
    keys_match(&err.key, key)
}

fn keys_match(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn read_inherited_process_env(key: &str) -> Option<String> {
    if crate::shell::inherited_env_is_stripped(key)
        || lpm_vault::override_marker::names_the_marker(std::ffi::OsStr::new(key))
    {
        return None;
    }
    std::env::var(key).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_open_url_validates_identifiers_and_excludes_paths_or_extra_params() {
        let url = build_vault_open_url("proj-123_a.b", "development", "CLOUDFLARE_API_TOKEN")
            .expect("valid identifiers must build a deep link");
        assert_eq!(
            url,
            "lpm-vault://open?vault=proj-123_a.b&env=development&key=CLOUDFLARE_API_TOKEN"
        );
        assert!(build_vault_open_url("../escape", "default", "KEY").is_err());
        assert!(build_vault_open_url("proj/sub", "default", "KEY").is_err());
        assert!(build_vault_open_url("", "default", "KEY").is_err());
        assert!(build_vault_open_url("proj", "bad env", "KEY").is_err());
        assert!(build_vault_open_url("proj", "default", "1INVALID").is_err());
    }
}
