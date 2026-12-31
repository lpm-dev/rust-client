use super::{mark_script_child_env, should_skip_env_validation};
use crate::npm_context::NpmScriptContext;
use crate::{dotenv, lpm_json};
use lpm_common::color::Painted;
use lpm_common::{LpmError, sanitize_terminal_inline};
use std::collections::HashMap;
use std::path::Path;

/// Print a one-line environment context before script execution.
///
/// Example output:
///   Env: development (via lpm.json "dev") · 5 env secrets
pub(super) fn print_env_context(loaded: &LoadedEnv) {
    let env_label = sanitize_terminal_inline(loaded.env_name.as_deref().unwrap_or("default"));

    let via = match (loaded.source, &loaded.alias) {
        ("--env flag", _) => format!("via {}", "--env".dimmed()),
        ("lpm.json task", _) => "via lpm.json task".to_string(),
        ("lpm.json", Some(alias)) => {
            format!(
                "via lpm.json \"{}\"",
                sanitize_terminal_inline(alias).dimmed()
            )
        }
        _ => String::new(),
    };

    let vault_count = loaded.layers.vault_count();
    let vault_str = if vault_count > 0 {
        format!(
            "{} env secret{}",
            vault_count,
            if vault_count == 1 { "" } else { "s" }
        )
    } else {
        String::new()
    };
    let override_count = loaded.layers.override_count();
    let override_str = match override_count {
        0 => String::new(),
        count => dotenv::personal_overrides_here(count),
    };
    if override_count > 0 {
        dotenv::personal_overrides_shown(
            override_count,
            loaded.env_name.as_deref().unwrap_or("default"),
        );
        dotenv::log_personal_override_names(|| loaded.layers.override_names());
    }

    // Build parts and join with " · "
    let mut parts = Vec::new();
    if !via.is_empty() {
        parts.push(via);
    }
    if !vault_str.is_empty() {
        parts.push(vault_str);
    }
    if !override_str.is_empty() {
        parts.push(override_str);
    }

    use std::io::Write as _;
    let mut stderr = std::io::stderr().lock();
    if parts.is_empty() {
        let _ = writeln!(stderr, "  {} {}", "Env:".dimmed(), env_label.bold());
    } else {
        let _ = writeln!(
            stderr,
            "  {} {} ({})",
            "Env:".dimmed(),
            env_label.bold(),
            parts.join(" · ").dimmed()
        );
    }
}

/// Result of environment resolution + loading, including display metadata.
pub(crate) struct LoadedEnv {
    /// Layers 1, 2 and 4 of the environment to inject into the child.
    pub(crate) layers: dotenv::ProjectEnvLayers,
    /// The canonical environment name (e.g., "development", "production").
    /// `None` if no env was resolved (just .env + .env.local).
    pub(crate) env_name: Option<String>,
    /// The environment the vault was read for, `None` for `default` without
    /// a fallback.
    vault_environment: Option<String>,
    /// The alias that resolved to this env (e.g., "dev" → "development").
    alias: Option<String>,
    /// How the env was determined.
    source: &'static str,
    /// Secret-protection classification for the loaded Vault/override values.
    pub(crate) classification: dotenv::ProtectedEnvClassification,
    /// Schema keys explicitly declared `secret: true`, used for value-based
    /// masking during `lpm verify` and cron execution without changing
    /// protection classification or task-cache rules.
    declared_secret_keys: std::collections::BTreeSet<String>,
    /// Schema keys declared with `secret: false`, skipped by extra value-based
    /// masking on unprotected projects and cron heuristic scans.
    declared_non_secret_keys: std::collections::BTreeSet<String>,
    /// Whether callers requested `PatternSet` construction (false on cache
    /// verification rebuilds that discard masking patterns).
    with_patterns: bool,
    /// Keeps value-based masking patterns active when no outer
    /// [`lpm_common::secret_mask::ActiveMaskSession`] is open.
    extra_mask_guard: Option<lpm_common::secret_mask::ActiveMaskGuard>,
}

pub(crate) fn schema_secret_partition(
    schema: Option<&lpm_env::EnvSchema>,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut secrets = std::collections::BTreeSet::new();
    let mut non_secrets = std::collections::BTreeSet::new();
    if let Some(schema) = schema {
        for (key, rule) in &schema.vars {
            if rule.secret {
                secrets.insert(key.clone());
            } else if rule.is_explicitly_non_secret() {
                non_secrets.insert(key.clone());
            }
        }
    }
    (secrets, non_secrets)
}

fn cron_secret_masking_active_from_env(
    cron_val: Option<&std::ffi::OsStr>,
    log_policy_val: Option<&std::ffi::OsStr>,
) -> bool {
    cron_val.is_some_and(|v| v == "1")
        && !log_policy_val.is_some_and(|v| v.eq_ignore_ascii_case("full"))
}

pub(crate) fn cron_secret_masking_active() -> bool {
    cron_secret_masking_active_from_env(
        std::env::var_os("LPM_CRON").as_deref(),
        std::env::var_os("LPM_CRON_LOG_POLICY").as_deref(),
    )
}

pub(crate) fn cron_log_policy_is_full() -> bool {
    !super::is_verify_active()
        && std::env::var_os("LPM_CRON").is_some_and(|v| v == "1")
        && std::env::var_os("LPM_CRON_LOG_POLICY").is_some_and(|v| v.eq_ignore_ascii_case("full"))
}

pub(crate) fn known_secret_masking_active() -> bool {
    super::is_verify_active() || cron_secret_masking_active()
}

fn key_in_set(set: &std::collections::BTreeSet<String>, key: &str) -> bool {
    if cfg!(windows) {
        set.iter().any(|entry| entry.eq_ignore_ascii_case(key))
    } else {
        set.contains(key)
    }
}

fn key_in_map(map: &HashMap<String, String>, key: &str) -> bool {
    if cfg!(windows) {
        map.keys().any(|entry| entry.eq_ignore_ascii_case(key))
    } else {
        map.contains_key(key)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn activate_known_secret_masking_if_needed(
    vault_values: &HashMap<String, String>,
    overrides: &HashMap<String, String>,
    child: &dotenv::ChildEnv,
    is_protected: bool,
    hidden_keys: &std::collections::BTreeSet<String>,
    declared_secret_keys: &std::collections::BTreeSet<String>,
    declared_non_secret_keys: &std::collections::BTreeSet<String>,
) -> Option<lpm_common::secret_mask::ActiveMaskGuard> {
    let in_verify = super::is_verify_active();
    let in_cron = cron_secret_masking_active();
    if !in_verify && !in_cron {
        return None;
    }

    use lpm_common::secret_mask::{PatternSet, SecretInput};
    let mut inputs = Vec::new();
    let classify_vault_or_override = |key: &str| -> Option<bool> {
        if key_in_set(declared_secret_keys, key) {
            return Some(true);
        }
        if is_protected {
            return key_in_set(hidden_keys, key).then_some(false);
        }
        (!key_in_set(declared_non_secret_keys, key)).then_some(false)
    };

    for (key, value) in vault_values {
        if value.is_empty() {
            continue;
        }
        if let Some(forced) = classify_vault_or_override(key) {
            inputs.push(if forced {
                SecretInput::forced_value(key, value.as_str())
            } else {
                SecretInput::value(key, value.as_str())
            });
        }
    }

    for key in child.vault_keys() {
        if let Some(value) = dotenv::env_map_get(child.vars(), key)
            && !value.is_empty()
            && let Some(forced) = classify_vault_or_override(key)
        {
            inputs.push(if forced {
                SecretInput::forced_value(key, value.as_str())
            } else {
                SecretInput::value(key, value.as_str())
            });
        }
    }

    for (key, value) in overrides {
        if value.is_empty() {
            continue;
        }
        if let Some(forced) = classify_vault_or_override(key) {
            inputs.push(if forced {
                SecretInput::forced_value(key, value.as_str())
            } else {
                SecretInput::value(key, value.as_str())
            });
        }
    }

    if !declared_secret_keys.is_empty() {
        // Collect process env once via `vars_os` on Windows so non-UTF-8
        // entries never panic and repeated key lookups stay O(env).
        let windows_process_env: Option<Vec<(String, String)>> = cfg!(windows).then(|| {
            std::env::vars_os()
                .filter_map(|(k, v)| {
                    let k = k.into_string().ok()?;
                    let v = v.into_string().ok()?;
                    (!v.is_empty()).then_some((k, v))
                })
                .collect()
        });
        for key in declared_secret_keys {
            if let Some(value) = dotenv::env_map_get(child.vars(), key)
                && !value.is_empty()
            {
                inputs.push(SecretInput::forced_value(key, value.as_str()));
            }
            if let Some(process_env) = windows_process_env.as_ref() {
                for (env_key, value) in process_env {
                    if env_key.eq_ignore_ascii_case(key) {
                        inputs.push(SecretInput::forced_value(key, value.as_str()));
                    }
                }
            } else if let Some(value) = std::env::var_os(key)
                .and_then(|v| v.into_string().ok())
                .filter(|value| !value.is_empty())
            {
                inputs.push(SecretInput::forced_value(key, value));
            }
        }
    }

    if in_cron {
        for (key, value) in child.vars() {
            if value.is_empty() || key_in_set(declared_non_secret_keys, key) {
                continue;
            }
            if is_protected
                && !key_in_set(declared_secret_keys, key)
                && !key_in_set(hidden_keys, key)
                && (key_in_map(vault_values, key)
                    || key_in_map(overrides, key)
                    || child.vault_keys().iter().any(|vault_key| {
                        if cfg!(windows) {
                            vault_key.eq_ignore_ascii_case(key)
                        } else {
                            vault_key == key
                        }
                    }))
            {
                continue;
            }
            if lpm_common::secret_mask::is_secret_env_name(key)
                || lpm_common::secret_mask::known_key_prefix(value).is_some()
            {
                inputs.push(SecretInput::value(key, value.as_str()));
            }
        }
    }

    if inputs.is_empty() {
        return None;
    }
    let patterns = PatternSet::build(&inputs);
    if patterns.is_empty() {
        return None;
    }
    Some(lpm_common::secret_mask::activate_for_session(patterns))
}

impl LoadedEnv {
    /// The environment of a child without service values: layers 1, 2 and 4,
    /// moved out with what the personal overrides decide in it.
    pub(crate) fn take_child_env(&mut self) -> Result<dotenv::ChildEnv, LpmError> {
        if !self.with_patterns || !known_secret_masking_active() {
            return self.layers.take_child_env();
        }
        let is_protected = self.layers.protection().is_protected();
        let vault_values = self.layers.vault_values().clone();
        let overrides = self.layers.overrides().set.clone();
        let child = self.layers.take_child_env()?;
        if let Some(guard) = activate_known_secret_masking_if_needed(
            &vault_values,
            &overrides,
            &child,
            is_protected,
            &self.classification.hidden_keys,
            &self.declared_secret_keys,
            &self.declared_non_secret_keys,
        ) {
            self.extra_mask_guard = Some(guard);
        }
        Ok(child)
    }

    /// Registers this environment's active masking patterns into the current
    /// [`lpm_common::secret_mask::ActiveMaskSession`] (when open) or for the
    /// lifetime of the returned RAII guard. No-op when unprotected.
    pub(crate) fn activate_masking(&self) -> lpm_common::secret_mask::ActiveMaskGuard {
        match &self.classification.pattern_set {
            Some(patterns) => {
                lpm_common::secret_mask::activate_for_session(std::sync::Arc::clone(patterns))
            }
            None => lpm_common::secret_mask::ActiveMaskGuard::inactive(),
        }
    }

    /// Opens a Level-3 broker session for this loaded environment when the
    /// project has brokered bindings, returning an RAII guard that outlives
    /// `ChildEnv` and supplies the trusted stand-in/proxy env vars.
    pub(crate) fn open_broker_session(
        &self,
        project_dir: &Path,
        config: Option<&lpm_json::LpmJsonConfig>,
        command_label: Option<&str>,
        banner_command_hint: Option<&str>,
        child_vars_for_warnings: &HashMap<String, String>,
    ) -> Result<crate::broker_session::BrokerRuntimeGuard, LpmError> {
        let env = self.env_name.as_deref().unwrap_or("default");
        let values_env = self.layers.values_environment();
        let local_domains = config
            .map(crate::local_domains::configured_hostnames)
            .unwrap_or_default();
        let workspace_ts_trusted = crate::exec::workspace_ts_runtime_trusted_env(project_dir);
        crate::broker_session::BrokerRuntimeGuard::open_for_layers(
            project_dir,
            env,
            values_env,
            config.and_then(|c| c.vault.as_deref()),
            self.layers.brokered(),
            self.layers.broker_binding_ids(),
            command_label,
            banner_command_hint,
            &local_domains,
            &workspace_ts_trusted,
            child_vars_for_warnings,
            crate::broker_session::BrokerPolicy::Open,
        )
    }
}

/// Machine-readable reason why [`ProjectMaskingState::FailClosed`] was
/// returned so callers can display accurate remediation guidance without
/// string-matching internal diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectMaskingFailClosedKind {
    /// `lpm.json` could not be parsed.
    InvalidConfig,
    /// A partial approval window omitted one or more environment classes, so
    /// full-project secret masking patterns could not be assembled.
    PartialApprovalWindow,
    /// Vault protection state is unavailable, damaged, or changed mid-read.
    VaultUnavailableOrDamaged,
}

/// Result of probing and loading output-masking patterns for a standalone
/// consumer (`lpm dev` inspector, `lpm tunnel`, `lpm mcp serve`, `lpm inspect`).
#[derive(Clone)]
pub enum ProjectMaskingState {
    /// The project has no vault or no `protected` marker (zero Vault value
    /// reads performed).
    Unprotected,
    /// The project is protected and its masking patterns were compiled (`None`
    /// only when the protected project currently has no hidden values that
    /// produce masking patterns).
    Protected(Option<std::sync::Arc<lpm_common::secret_mask::PatternSet>>),
    /// The project is protected or its companion marker is damaged, and
    /// patterns could not be loaded; callers must fail closed and redact
    /// output.
    FailClosed {
        kind: ProjectMaskingFailClosedKind,
        reason: String,
    },
}

impl std::fmt::Debug for ProjectMaskingState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unprotected => formatter.write_str("ProjectMaskingState::Unprotected"),
            Self::Protected(patterns) => formatter
                .debug_tuple("ProjectMaskingState::Protected")
                .field(&patterns.is_some())
                .finish(),
            Self::FailClosed { kind, reason } => formatter
                .debug_struct("ProjectMaskingState::FailClosed")
                .field("kind", kind)
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Probes only the open companion marker first and loads masking patterns for
/// `project_dir` when the project is protected, without modifying the
/// process-wide [`lpm_common::secret_mask::ActiveMaskSession`].
///
/// On unprotected projects this performs zero Vault value reads and triggers no
/// approval prompts. When `all_environments` is `true`, hidden values across
/// every Vault environment (and personal overrides) are merged into one
/// [`lpm_common::secret_mask::PatternSet`] for standalone consumers (`lpm tunnel`,
/// `lpm inspect`, `lpm mcp serve`) that don't know which environment a child or
/// local server is using.
pub fn load_project_mask_patterns(
    project_dir: &Path,
    script_name: Option<&str>,
    env_mode: Option<&str>,
    all_environments: bool,
) -> ProjectMaskingState {
    match lpm_vault::project_protection_marker_state(project_dir) {
        lpm_vault::ProjectMarkerProtection::Unprotected => return ProjectMaskingState::Unprotected,
        lpm_vault::ProjectMarkerProtection::Damaged(reason) => {
            return ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                reason,
            };
        }
        lpm_vault::ProjectMarkerProtection::Protected => {}
    }

    let config = match lpm_json::read_lpm_json_with_workspace_env_contract(project_dir) {
        Ok(config) => config,
        Err(error) => {
            return ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::InvalidConfig,
                reason: error,
            };
        }
    };

    if all_environments {
        return match lpm_vault::try_get_all_run_environments(project_dir) {
            Ok(all) => masking_state_for_all_environments(
                &all,
                config.as_ref().and_then(|c| c.env_schema.as_ref()),
            ),
            Err(error) => ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                reason: error,
            },
        };
    }

    match resolve_and_load_env_inner(
        project_dir,
        script_name.unwrap_or("dev"),
        env_mode,
        config.as_ref(),
        false,
        dotenv::OverridePolicy::Apply,
        true,
        false,
    ) {
        Ok(loaded) => match loaded.layers.protection() {
            lpm_vault::EffectiveProtection::Protected(_) => {
                ProjectMaskingState::Protected(loaded.classification.pattern_set)
            }
            lpm_vault::EffectiveProtection::FailClosed { reason } => {
                ProjectMaskingState::FailClosed {
                    kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                    reason: reason.clone(),
                }
            }
            lpm_vault::EffectiveProtection::Unprotected => ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                reason: "protection state changed while loading secret masking patterns".to_owned(),
            },
        },
        Err(error) => ProjectMaskingState::FailClosed {
            kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
            reason: error.to_string(),
        },
    }
}

fn masking_state_for_all_environments(
    all: &lpm_vault::AllRunEnvironments,
    schema: Option<&lpm_env::EnvSchema>,
) -> ProjectMaskingState {
    match &all.protection {
        lpm_vault::EffectiveProtection::FailClosed { reason } => {
            return ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                reason: reason.clone(),
            };
        }
        lpm_vault::EffectiveProtection::Unprotected => {
            return ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                reason:
                    "protection state changed while loading full-project secret masking patterns"
                        .to_owned(),
            };
        }
        lpm_vault::EffectiveProtection::Protected(_) => {}
    }
    if all.values_projected {
        return ProjectMaskingState::FailClosed {
            kind: ProjectMaskingFailClosedKind::PartialApprovalWindow,
            reason: "partial approval window omitted one or more environment classes; approve all environment classes in LPM Vault to load full-project secret masking patterns"
                .to_owned(),
        };
    }
    ProjectMaskingState::Protected(dotenv::build_all_environments_pattern_set(all, schema))
}

/// Resolve the env mode and load environment variables.
///
/// Loading order (later sources override earlier):
/// 1. `.env` → `.env.local` → `.env.{mode}` → `.env.{mode}.local`
/// 2. **LPM Vault** (Keychain-backed secrets) — highest priority
///
/// Priority for determining the mode:
/// 1. Explicit `--env=staging` flag (highest priority)
/// 2. `lpm.json` `env` mapping for this script name
/// 3. No mode (load just `.env` and `.env.local`)
pub(super) fn resolve_and_load_env(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    policy: dotenv::OverridePolicy,
) -> Result<LoadedEnv, LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract(project_dir)
        .map_err(LpmError::EnvValidation)?;
    resolve_and_load_env_with_config(
        project_dir,
        script_name,
        explicit_mode,
        config.as_ref(),
        policy,
    )
}

pub(super) fn resolve_and_load_env_with_config(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: dotenv::OverridePolicy,
) -> Result<LoadedEnv, LpmError> {
    resolve_and_load_env_with_schema_validation(
        project_dir,
        script_name,
        explicit_mode,
        config,
        !should_skip_env_validation(),
        policy,
    )
}

pub(crate) fn resolve_and_load_env_with_schema_validation(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    validate_schema: bool,
    policy: dotenv::OverridePolicy,
) -> Result<LoadedEnv, LpmError> {
    resolve_and_load_env_inner(
        project_dir,
        script_name,
        explicit_mode,
        config,
        validate_schema,
        policy,
        true,
        true,
    )
}

pub(crate) struct ResolvedScriptEnv<'a> {
    pub(crate) resolved: lpm_env::ResolvedEnv,
    pub(crate) source: &'static str,
    pub(crate) vault_env: Option<&'a [String]>,
    pub(crate) inherited_outer: bool,
    pub(crate) requested_label: Option<String>,
}

/// Resolved environment identity for multi-task / workspace pre-validation.
/// Uses the exact same precedence as script execution (`--env`, `tasks.<name>.env`,
/// `env.<script>`, inherited outer `--env`, then configured/implicit default).
pub struct ScriptEnvPrevalidationTarget {
    pub resolved: lpm_env::ResolvedEnv,
    pub inherited_outer: bool,
    pub requested_label: Option<String>,
}

/// Resolve a script's execution environment for pre-validation before spawning tasks.
pub fn resolve_script_env_for_prevalidation(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptEnvPrevalidationTarget, LpmError> {
    let resolved = resolve_env_for_script_in_project(
        Some(project_dir),
        Some(script_name),
        explicit_mode,
        config,
    )?;
    Ok(ScriptEnvPrevalidationTarget {
        resolved: resolved.resolved,
        inherited_outer: resolved.inherited_outer,
        requested_label: resolved.requested_label,
    })
}

pub(crate) fn resolve_env_for_script_in_project<'a>(
    inherit_project_dir: Option<&Path>,
    script_name: Option<&str>,
    explicit_mode: Option<&str>,
    config: Option<&'a lpm_json::LpmJsonConfig>,
) -> Result<ResolvedScriptEnv<'a>, LpmError> {
    let (resolved, source, inherited_outer, requested_label) = if let Some(m) = explicit_mode {
        if let Some(project_dir) = inherit_project_dir
            && let Some(cron_canonical) =
                dotenv::cron_preloaded_env_matching_explicit(project_dir, m, config)
        {
            let resolved = dotenv::resolve_stored_project_environment(&cron_canonical, config)?;
            (resolved, "cron --env", true, Some(m.to_owned()))
        } else {
            let resolved = match config {
                Some(c) => lpm_env::resolver::resolve_checked(m, &c.env, c.environments.as_ref())
                    .map_err(LpmError::EnvValidation)?,
                None => lpm_env::resolver::resolve_checked(m, &Default::default(), None)
                    .map_err(LpmError::EnvValidation)?,
            };
            (resolved, "--env flag", false, Some(m.to_owned()))
        }
    } else if let Some(project_dir) = inherit_project_dir
        && let Some(cron_canonical) = dotenv::cron_preloaded_env_for_project(project_dir)
    {
        let resolved = dotenv::resolve_stored_project_environment(&cron_canonical, config)?;
        (resolved, "cron --env", true, None)
    } else if let Some(script) = script_name
        && let Some(task_mode) = config
            .and_then(|config| config.tasks.get(script))
            .and_then(|task| task.env.as_deref())
    {
        let config = config.expect("task mode requires lpm.json");
        let resolved = lpm_env::resolver::resolve_checked(
            task_mode,
            &config.env,
            config.environments.as_ref(),
        )
        .map_err(LpmError::EnvValidation)?;
        (resolved, "lpm.json task", false, Some(task_mode.to_owned()))
    } else if let Some(script) = script_name
        && let Some(resolved) = config.and_then(|c| {
            lpm_env::resolver::resolve_from_script(script, &c.env, c.environments.as_ref())
        })
    {
        (resolved, "lpm.json", false, Some(script.to_owned()))
    } else if let Some(project_dir) = inherit_project_dir
        && let Some(outer_canonical) = dotenv::outer_selected_env_for_project(project_dir)
    {
        let resolved = dotenv::resolve_stored_project_environment(&outer_canonical, config)?;
        (resolved, "inherited --env", true, None)
    } else {
        (
            dotenv::resolve_project_environment(None, config)?,
            "default",
            false,
            None,
        )
    };
    lpm_env::resolver::validate_env_name(&resolved.canonical).map_err(|_| {
        LpmError::EnvValidation(lpm_env::resolver::invalid_identity_message(
            &resolved.canonical,
            resolved.alias.as_deref(),
        ))
    })?;
    let vault_env = script_name
        .and_then(|script| config.and_then(|c| c.tasks.get(script)))
        .and_then(|task| task.vault_env.as_deref());
    Ok(ResolvedScriptEnv {
        resolved,
        source,
        vault_env,
        inherited_outer,
        requested_label,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_and_load_env_inner(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    validate_schema: bool,
    policy: dotenv::OverridePolicy,
    with_patterns: bool,
    activate_session: bool,
) -> Result<LoadedEnv, LpmError> {
    let ResolvedScriptEnv {
        resolved,
        source,
        vault_env,
        inherited_outer,
        requested_label,
    } = resolve_env_for_script_in_project(
        Some(project_dir),
        Some(script_name),
        explicit_mode,
        config,
    )?;
    let resolved = Some(resolved);
    let env_name = resolved.as_ref().map(|env| env.canonical.as_str());
    let load_mode = resolved.as_ref().and_then(dotenv::resolved_load_mode);
    let file_path = resolved.as_ref().and_then(|env| env.file_path.as_deref());
    let mut layers = dotenv::load_project_env_layers_with_vault_env_and_metadata(
        project_dir,
        load_mode,
        file_path,
        requested_label.as_deref(),
        config,
        policy,
        vault_env,
        inherited_outer.then_some(true),
    )?;
    let mut classification = layers.classify_hidden_values_opts(
        load_mode.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT),
        config.and_then(|config| config.env_schema.as_ref()),
        with_patterns,
    );
    if !layers.protection().is_protected() && cron_log_policy_is_full() {
        classification.pattern_set = None;
    }
    if with_patterns {
        layers.cache_classification(&classification);
    }
    // Activate masking BEFORE schema validation so `LpmError::EnvValidation`
    // messages (which may quote invalid values for keys lacking `secret: true`)
    // are masked in both human and JSON error printers.
    let _session_guard = if activate_session {
        classification.pattern_set.as_ref().map(|patterns| {
            lpm_common::secret_mask::activate_for_session(std::sync::Arc::clone(patterns))
        })
    } else {
        None
    };
    if validate_schema {
        let validator = config
            .and_then(|config| config.env_schema.as_ref())
            .map(lpm_env::EnvValidator::new);
        layers = layers.into_validated(|child| {
            dotenv::validate_project_env_with_plan(
                child,
                validator.as_ref(),
                lpm_env::EvalContext {
                    environment: env_name.unwrap_or("default"),
                    stage: lpm_env::EnvStage::for_script(script_name),
                    service: None,
                },
            )
        })?;
    }

    let (declared_secret_keys, declared_non_secret_keys) =
        schema_secret_partition(config.and_then(|config| config.env_schema.as_ref()));

    Ok(LoadedEnv {
        layers,
        env_name: env_name.map(str::to_string),
        vault_environment: load_mode.map(str::to_owned),
        alias: resolved.and_then(|env| env.alias),
        source,
        classification,
        declared_secret_keys,
        declared_non_secret_keys,
        with_patterns,
        extra_mask_guard: None,
    })
}

/// Load the exact environment that a named script or task receives.
///
/// This applies the same precedence as script execution: an explicit mode,
/// then `tasks.<name>.env`, then the `lpm.json` script mapping, then the
/// default environment.
pub fn load_script_env(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    policy: dotenv::OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    resolve_and_load_env(project_dir, script_name, explicit_mode, policy)?
        .take_child_env()
        .map(dotenv::ChildEnv::into_vars)
}

/// Load a script environment using a configuration that the caller already parsed.
pub fn load_script_env_with_config(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: dotenv::OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    resolve_and_load_env_with_config(project_dir, script_name, explicit_mode, config, policy)?
        .take_child_env()
        .map(dotenv::ChildEnv::into_vars)
}

/// A script's validated final environment, and how many personal overrides
/// changed it.
pub struct ScriptChildEnv {
    pub vars: HashMap<String, String>,
    pub personal_overrides: usize,
    /// See [`lpm_vault::RunEnvironment::overrides_identity`].
    pub project_overrides: Option<lpm_vault::OverridesIdentity>,
    /// The environment whose values the vault gave, `default` when none
    /// was resolved.
    pub vault_environment: String,
    /// What identifies the values the vault gave (filtered by `vaultEnv`), as
    /// an lpm the script starts reads them; `None` when it gave none.
    pub vault_values: Option<lpm_vault::ValuesIdentity>,
    /// Filtered Vault values map (populated only when protected so callers can
    /// derive a keyed `ValuesIdentity` for nested-`lpm` marker matching without
    /// plain SHA-256 over hidden values).
    pub protected_vault_values: HashMap<String, String>,
    /// Digest of ONLY the public Vault values (filtered by `vaultEnv`).
    pub public_vault_values: Option<lpm_vault::ValuesIdentity>,
    /// Hidden Vault values (filtered by `vaultEnv`) to be fingerprinted ONLY
    /// via HMAC keyed by `__lpm_cache_hmac__`. Empty when unprotected or when
    /// `vaultEnv` selects only public keys.
    pub hidden_vault_values: HashMap<String, String>,
    /// Effective secret-protection policy for this project.
    pub protection: lpm_vault::EffectiveProtection,
    /// Whether level-3 brokered credentials are active (disables task cache).
    pub has_brokered_credentials: bool,
    /// Hidden Vault/override key names that actually reach this child process.
    pub hidden_keys: std::collections::BTreeSet<String>,
    /// Hidden Vault-only key names reaching this child process (excludes
    /// personal-override-only keys so notices never leak personal override
    /// names into shared logs).
    pub hidden_vault_keys: std::collections::BTreeSet<String>,
    /// Active masking pattern set for this task's hidden values; `None` when
    /// unprotected, when `with_patterns` was `false`, or when no hidden value
    /// yields masking patterns.
    pub pattern_set: Option<std::sync::Arc<lpm_common::secret_mask::PatternSet>>,
    /// Vault/override keys excluded by `tasks.<name>.vaultEnv` so task-cache
    /// fingerprinting and launchers also strip inherited parent copies.
    pub stripped_vault_keys: Vec<String>,
    /// Unchanged outer project-injected env keys stripped for this child so
    /// task-cache fingerprinting ignores outer `.env` leakage too.
    pub outer_injected_keys_to_strip: Vec<String>,
    /// Keys loaded from encrypted vault storage (`lpm env set`) that reach
    /// this child process, regardless of project protection level.
    pub vault_secret_keys: std::collections::BTreeSet<String>,
}

/// Load the validated final script environment for task-cache fingerprinting.
/// A change to the effective environment, personal overrides included under
/// [`dotenv::OverridePolicy::Apply`], changes the result.
#[allow(clippy::too_many_arguments)]
pub fn load_script_child_env_with_config(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    path: &str,
    command: &str,
    context: &NpmScriptContext,
    policy: dotenv::OverridePolicy,
) -> Result<ScriptChildEnv, LpmError> {
    load_script_child_env_with_config_opts(
        project_dir,
        script_name,
        explicit_mode,
        config,
        path,
        command,
        context,
        policy,
        true,
    )
}

/// Like [`load_script_child_env_with_config`], allowing verification rebuilds
/// to set `with_patterns = false` so they don't rebuild a discarded
/// `PatternSet`.
#[allow(clippy::too_many_arguments)]
pub fn load_script_child_env_with_config_opts(
    project_dir: &Path,
    script_name: &str,
    explicit_mode: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    path: &str,
    command: &str,
    context: &NpmScriptContext,
    policy: dotenv::OverridePolicy,
    with_patterns: bool,
) -> Result<ScriptChildEnv, LpmError> {
    let mut loaded = resolve_and_load_env_inner(
        project_dir,
        script_name,
        explicit_mode,
        config,
        false,
        policy,
        with_patterns,
        with_patterns,
    )?;
    let protection = loaded.layers.protection().clone();
    let has_brokered_credentials = loaded.layers.has_brokered_credentials();
    let vault_values = if protection.is_protected() {
        None
    } else {
        loaded.layers.vault_values_identity()
    };
    let protected_vault_values = if protection.is_protected() {
        loaded.layers.vault_values_map()
    } else {
        HashMap::new()
    };
    let mut vault_secret_keys: std::collections::BTreeSet<String> =
        loaded.layers.vault_values_map().into_keys().collect();
    let (public_vault_values, hidden_vault_values) = loaded
        .layers
        .partitioned_vault_values(&loaded.classification.hidden_keys);
    let mut vars = loaded.take_child_env()?;
    let personal_overrides = vars.override_count();
    let project_overrides = vars.overrides_identity();
    mark_script_child_env(&mut vars);
    vars.apply_npm_context_with_path(context, script_name, command, Some(path));
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    dotenv::validate_child_env(
        &mut vars,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: loaded.env_name.as_deref().unwrap_or("default"),
            stage: lpm_env::EnvStage::for_script(script_name),
            service: None,
        },
        path,
        validate_schema,
    )?;
    let stripped_vault_keys = vars.stripped_vault_keys().to_vec();
    let outer_injected_keys_to_strip = vars.outer_injected_keys_to_strip().to_vec();
    let final_vars = vars.into_vars();
    let hidden_keys: std::collections::BTreeSet<String> = loaded
        .classification
        .hidden_keys
        .into_iter()
        .filter(|key| dotenv::env_map_get(&final_vars, key).is_some())
        .collect();
    let hidden_vault_keys: std::collections::BTreeSet<String> = hidden_vault_values
        .keys()
        .filter(|key| dotenv::env_map_get(&final_vars, key).is_some())
        .cloned()
        .collect();
    vault_secret_keys.retain(|key| dotenv::env_map_get(&final_vars, key).is_some());
    Ok(ScriptChildEnv {
        vars: final_vars,
        personal_overrides,
        project_overrides,
        vault_environment: loaded
            .vault_environment
            .take()
            .unwrap_or_else(|| lpm_env::DEFAULT_ENVIRONMENT.to_owned()),
        vault_values,
        protected_vault_values,
        public_vault_values,
        hidden_vault_values,
        protection,
        has_brokered_credentials,
        hidden_keys,
        hidden_vault_keys,
        pattern_set: loaded.classification.pattern_set,
        stripped_vault_keys,
        outer_injected_keys_to_strip,
        vault_secret_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn script_env_mapping_loads_the_exact_configured_file_path() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("config")).unwrap();
        fs::write(
            dir.path().join("config/dev.env"),
            "LPM_EXACT_ENV_MAPPING_TEST=from-configured-path\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".env.dev"),
            "LPM_EXACT_ENV_MAPPING_TEST=from-derived-path\n",
        )
        .unwrap();
        let config = lpm_json::parse_lpm_json(r#"{"env":{"dev":"config/dev.env"}}"#).unwrap();

        let loaded = load_script_env_with_config(
            dir.path(),
            "dev",
            None,
            Some(&config),
            dotenv::OverridePolicy::Exclude,
        )
        .unwrap();

        assert_eq!(
            loaded.get("LPM_EXACT_ENV_MAPPING_TEST").map(String::as_str),
            Some("from-configured-path")
        );
    }

    #[test]
    fn all_environments_masking_fails_closed_when_values_are_projected() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj-projected-mask");
        record.public.insert(
            "default".into(),
            std::collections::BTreeSet::from(["PUBLIC_URL".into()]),
        );

        let mut values = lpm_vault::EnvironmentMap::new();
        values.insert(
            "default".to_owned(),
            HashMap::from([("PUBLIC_URL".to_owned(), "https://example.com".to_owned())]),
        );

        let projected = lpm_vault::AllRunEnvironments {
            values: values.clone(),
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record.clone()),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };

        assert!(
            matches!(
                masking_state_for_all_environments(&projected, None),
                ProjectMaskingState::FailClosed {
                    kind: ProjectMaskingFailClosedKind::PartialApprovalWindow,
                    ..
                }
            ),
            "projected all-environments read must fail closed with PartialApprovalWindow rather than returning partial or empty patterns"
        );

        let unprojected = lpm_vault::AllRunEnvironments {
            values,
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        assert!(matches!(
            masking_state_for_all_environments(&unprojected, None),
            ProjectMaskingState::Protected(None)
        ));
    }

    #[test]
    fn all_environments_masking_fails_closed_on_damaged_or_downgraded_protection() {
        let fail_closed = lpm_vault::AllRunEnvironments {
            values: lpm_vault::EnvironmentMap::new(),
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::FailClosed {
                reason: "damaged policy".to_owned(),
            },
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        assert!(matches!(
            masking_state_for_all_environments(&fail_closed, None),
            ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                ref reason,
            } if reason == "damaged policy"
        ));

        let unprotected = lpm_vault::AllRunEnvironments {
            values: lpm_vault::EnvironmentMap::new(),
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Unprotected,
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        assert!(matches!(
            masking_state_for_all_environments(&unprotected, None),
            ProjectMaskingState::FailClosed {
                kind: ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                ..
            }
        ));
    }

    static VERIFY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct ScopedVerifyActive<'a> {
        _lock: std::sync::MutexGuard<'a, ()>,
    }

    impl<'a> ScopedVerifyActive<'a> {
        fn inactive() -> Self {
            let lock = VERIFY_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            crate::script::set_verify_active_root(None);
            Self { _lock: lock }
        }

        fn active(root: &Path) -> Self {
            let lock = VERIFY_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            crate::script::set_verify_active_root(Some(root.display().to_string()));
            Self { _lock: lock }
        }
    }

    impl Drop for ScopedVerifyActive<'_> {
        fn drop(&mut self) {
            crate::script::set_verify_active_root(None);
        }
    }

    #[test]
    fn plain_run_keeps_inherited_output_for_an_unprotected_project() {
        let _verify = ScopedVerifyActive::inactive();
        let _session = lpm_common::secret_mask::ActiveMaskSession::enter();
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "API_SECRET=plain-run-secret-value-12345\n",
        )
        .unwrap();
        let config =
            lpm_json::parse_lpm_json(r#"{"envSchema":{"vars":{"API_SECRET":{"secret":true}}}}"#)
                .unwrap();

        let mut loaded = resolve_and_load_env_with_config(
            dir.path(),
            "test",
            None,
            Some(&config),
            dotenv::OverridePolicy::Apply,
        )
        .unwrap();
        let _guard = loaded.activate_masking();
        let child = loaded.take_child_env().unwrap();
        assert_eq!(
            child.vars().get("API_SECRET").map(String::as_str),
            Some("plain-run-secret-value-12345")
        );
        assert_eq!(
            lpm_common::secret_mask::mask_active_str("plain-run-secret-value-12345"),
            "plain-run-secret-value-12345",
            "plain run on an unprotected project must not activate output masking for its secret"
        );
    }

    #[test]
    fn verify_masking_respects_protected_public_keys_and_non_secret_schema() {
        let dir = tempfile::tempdir().unwrap();
        let _verify = ScopedVerifyActive::active(dir.path());
        let _session = lpm_common::secret_mask::ActiveMaskSession::enter();

        let vault_values = HashMap::from([
            (
                "NEXT_PUBLIC_TAG".to_string(),
                "public-frontend-token-xyz12345".to_string(),
            ),
            (
                "EXPLICIT_PUBLIC".to_string(),
                "explicit-public-value-xyz67890".to_string(),
            ),
            (
                "DB_SECRET".to_string(),
                "protected-hidden-secret-998877".to_string(),
            ),
        ]);
        let overrides = HashMap::new();
        let child = dotenv::ChildEnv::default();
        let hidden_keys = std::collections::BTreeSet::from(["DB_SECRET".to_string()]);
        let declared_secrets = std::collections::BTreeSet::new();
        let declared_non_secrets = std::collections::BTreeSet::new();

        let _guard = activate_known_secret_masking_if_needed(
            &vault_values,
            &overrides,
            &child,
            true,
            &hidden_keys,
            &declared_secrets,
            &declared_non_secrets,
        )
        .expect("hidden vault key should activate masking");

        assert_eq!(
            lpm_common::secret_mask::mask_active_str("public-frontend-token-xyz12345"),
            "public-frontend-token-xyz12345",
            "protected project public key outside hidden_keys must not be masked"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_active_str("explicit-public-value-xyz67890"),
            "explicit-public-value-xyz67890",
            "protected project explicit public key outside hidden_keys must not be masked"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_active_str("protected-hidden-secret-998877"),
            "[hidden:DB_SECRET]"
        );

        drop(_guard);

        // On an unprotected project, a key explicitly declared `secret: false`
        // in schema must not be masked even if present in Vault.
        let non_secret_vault = HashMap::from([(
            "PUBLIC_API_KEY".to_string(),
            "non-secret-declared-value-554433".to_string(),
        )]);
        let declared_non_secrets = std::collections::BTreeSet::from(["PUBLIC_API_KEY".to_string()]);
        let guard = activate_known_secret_masking_if_needed(
            &non_secret_vault,
            &overrides,
            &child,
            false,
            &std::collections::BTreeSet::new(),
            &declared_secrets,
            &declared_non_secrets,
        );
        assert!(
            guard.is_none(),
            "key declared secret: false in schema must be skipped"
        );
    }

    #[test]
    fn take_child_env_skips_extra_masking_when_with_patterns_is_false() {
        let dir = tempfile::tempdir().unwrap();
        let _verify = ScopedVerifyActive::active(dir.path());
        let _session = lpm_common::secret_mask::ActiveMaskSession::enter();
        fs::write(
            dir.path().join(".env"),
            "API_SECRET=discarded-rebuild-secret-12345\n",
        )
        .unwrap();
        let config =
            lpm_json::parse_lpm_json(r#"{"envSchema":{"vars":{"API_SECRET":{"secret":true}}}}"#)
                .unwrap();

        let _child = load_script_child_env_with_config_opts(
            dir.path(),
            "test",
            None,
            Some(&config),
            "",
            "echo ok",
            &NpmScriptContext::new(None, None, dir.path(), dir.path()),
            dotenv::OverridePolicy::Apply,
            false,
        )
        .unwrap();
        assert_eq!(
            lpm_common::secret_mask::mask_active_str("discarded-rebuild-secret-12345"),
            "discarded-rebuild-secret-12345",
            "with_patterns=false rebuild must not activate extra masking for its secret"
        );
    }

    #[test]
    fn cron_secret_masking_respects_log_policy_full() {
        use std::ffi::OsStr;
        assert!(!cron_secret_masking_active_from_env(None, None));
        assert!(cron_secret_masking_active_from_env(
            Some(OsStr::new("1")),
            None
        ));
        assert!(cron_secret_masking_active_from_env(
            Some(OsStr::new("1")),
            Some(OsStr::new("redacted"))
        ));
        assert!(!cron_secret_masking_active_from_env(
            Some(OsStr::new("1")),
            Some(OsStr::new("full"))
        ));
        assert!(!cron_secret_masking_active_from_env(
            Some(OsStr::new("1")),
            Some(OsStr::new("FULL"))
        ));
    }

    #[test]
    fn verify_masking_keeps_omitted_secret_vault_key_masked_and_exempts_explicit_secret_false() {
        let dir = tempfile::tempdir().unwrap();
        let _verify = ScopedVerifyActive::active(dir.path());
        let _session = lpm_common::secret_mask::ActiveMaskSession::enter();

        let config = lpm_json::parse_lpm_json(
            r#"{"envSchema":{"vars":{"DATABASE_URL":{"required":true},"APP_TAG":{"secret":false},"EXPLICIT_SECRET":{"secret":true}}}}"#,
        )
        .unwrap();
        let (declared_secrets, declared_non_secrets) =
            schema_secret_partition(config.env_schema.as_ref());

        let db_secret = "postgres://admin:omitted-secret-rule-998877@db.internal/app";
        let public_val = "explicit-non-secret-vault-value-554433";
        let vault_values = HashMap::from([
            ("DATABASE_URL".to_string(), db_secret.to_string()),
            ("APP_TAG".to_string(), public_val.to_string()),
        ]);
        let overrides = HashMap::new();
        let child = dotenv::ChildEnv::default();

        let _guard = activate_known_secret_masking_if_needed(
            &vault_values,
            &overrides,
            &child,
            false,
            &std::collections::BTreeSet::new(),
            &declared_secrets,
            &declared_non_secrets,
        )
        .expect("omitted-secret vault key must activate masking");

        assert!(
            !lpm_common::secret_mask::mask_active_str(db_secret)
                .contains("omitted-secret-rule-998877"),
            "vault key with schema {{required:true}} (omitted secret) must stay masked"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_active_str(public_val),
            public_val,
            "vault key with explicit secret:false must be exempted from masking"
        );
    }
}
