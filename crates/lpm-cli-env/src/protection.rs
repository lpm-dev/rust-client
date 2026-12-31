//! Secret-hiding classification, display formatting, print/export omission,
//! and outbound destination gates shared across `lpm env` commands.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_common::secret_mask::{
    PatternSet, format_brokered_context, format_generic_mask, format_hidden_display,
};
use lpm_env::{EnvSchema, EnvVarRule, EvalContext, PrintFormat};
use lpm_vault::{
    AllRunEnvironments, ApprovedDestination, BrokeredKeyEntry, DestinationKind, EffectiveBrokered,
    EffectiveProtection, EnvironmentMap, PersonalOverrides, StoredEnvironmentsWithProtection,
};

pub(super) fn unreadable_brokered_mirror_error() -> LpmError {
    LpmError::EnvProjectRefused(
        "this project's brokered key mirror is unreadable; open LPM Vault to restore it".into(),
    )
}

pub(super) fn canonical_registry_origin(registry_url: &str) -> Result<String, LpmError> {
    lpm_vault::crypto::personal::registry_origin(registry_url).map_err(LpmError::Env)
}

pub(super) fn lpm_provider_for_registry(registry_url: &str) -> Result<String, LpmError> {
    let origin = canonical_registry_origin(registry_url)?;
    Ok(ApprovedDestination::lpm_provider_for_origin(&origin))
}

pub(super) fn oidc_provider_for_registry(
    provider: &str,
    registry_url: &str,
) -> Result<String, LpmError> {
    let origin = canonical_registry_origin(registry_url)?;
    Ok(ApprovedDestination::oidc_provider_for_origin(
        provider, &origin,
    ))
}

enum OverridesRef<'a> {
    HashMap(&'a HashMap<String, PersonalOverrides>),
    BTreeMap(&'a BTreeMap<String, PersonalOverrides>),
}

/// Project-wide secret classifier built from a single Vault snapshot and
/// optional `lpm.json` schema. Always receives both team values and personal
/// overrides (empty on unprotected projects) so hidden personal overrides
/// always participate in taint classification. Taint patterns are built lazily
/// on first check of a statically public value so `FailClosed`, `Unprotected`,
/// and statically hidden lookups never compile an Aho-Corasick automaton.
pub(super) struct ProjectEnvClassifier<'a> {
    values: &'a EnvironmentMap,
    overrides: OverridesRef<'a>,
    protection: &'a EffectiveProtection,
    brokered: &'a EffectiveBrokered,
    cross_class_tainted_keys: &'a BTreeSet<(String, String)>,
    cross_class_tainted_index: OnceCell<HashSet<(&'a str, &'a str)>>,
    schema: Option<&'a EnvSchema>,
    taint_patterns: OnceCell<Option<Arc<PatternSet>>>,
}

impl<'a> ProjectEnvClassifier<'a> {
    pub(super) fn new(all: &'a AllRunEnvironments, schema: Option<&'a EnvSchema>) -> Self {
        Self {
            values: &all.values,
            overrides: OverridesRef::HashMap(&all.overrides),
            protection: &all.protection,
            brokered: &all.brokered,
            cross_class_tainted_keys: &all.cross_class_tainted_keys,
            cross_class_tainted_index: OnceCell::new(),
            schema,
            taint_patterns: OnceCell::new(),
        }
    }

    pub(super) fn from_stored(
        stored: &'a StoredEnvironmentsWithProtection,
        schema: Option<&'a EnvSchema>,
    ) -> Self {
        Self {
            values: &stored.values,
            overrides: OverridesRef::BTreeMap(&stored.overrides),
            protection: &stored.protection,
            brokered: &stored.brokered,
            cross_class_tainted_keys: &stored.cross_class_tainted_keys,
            cross_class_tainted_index: OnceCell::new(),
            schema,
            taint_patterns: OnceCell::new(),
        }
    }

    #[inline]
    pub(super) fn is_protected(&self) -> bool {
        self.protection.is_protected()
    }

    #[inline]
    pub(super) fn is_fail_closed(&self) -> bool {
        matches!(self.protection, EffectiveProtection::FailClosed { .. })
    }

    fn get_taint_patterns(&self) -> Option<&Arc<PatternSet>> {
        self.taint_patterns
            .get_or_init(|| {
                if !matches!(self.protection, EffectiveProtection::Protected(_)) {
                    return None;
                }
                match self.overrides {
                    OverridesRef::HashMap(map) => {
                        lpm_runner::dotenv::build_pattern_set_from_environments(
                            self.values,
                            map,
                            self.protection,
                            self.cross_class_tainted_keys,
                            self.schema,
                        )
                    }
                    OverridesRef::BTreeMap(map) => {
                        lpm_runner::dotenv::build_pattern_set_from_environments(
                            self.values,
                            map,
                            self.protection,
                            self.cross_class_tainted_keys,
                            self.schema,
                        )
                    }
                }
            })
            .as_ref()
    }

    /// Whether `(environment, key)` is hidden by policy/schema/brokered status
    /// alone, without inspecting its value for taint.
    pub(super) fn is_statically_hidden(&self, environment: &str, key: &str) -> bool {
        is_key_statically_hidden(
            self.protection,
            self.brokered,
            self.schema,
            environment,
            key,
        )
    }

    /// Whether `(environment, key, value)` is hidden on CLI surfaces.
    ///
    /// Setting-shaped hidden keys remain hidden on CLI surfaces until the user
    /// makes them public in LPM Vault.
    pub(super) fn is_hidden(&self, environment: &str, key: &str, value: &str) -> bool {
        if self.is_statically_hidden(environment, key) {
            return true;
        }
        if !self.is_protected() {
            return false;
        }
        if !self.cross_class_tainted_keys.is_empty() {
            let index = self.cross_class_tainted_index.get_or_init(|| {
                self.cross_class_tainted_keys
                    .iter()
                    .map(|(env, k)| (env.as_str(), k.as_str()))
                    .collect()
            });
            if index.contains(&(environment, key)) {
                return true;
            }
        }
        self.get_taint_patterns()
            .is_some_and(|patterns| patterns.contains_secret(value.as_bytes()))
    }

    /// Returns `(display_string, is_hidden)` for a Vault or override entry.
    pub(super) fn display_entry(
        &self,
        environment: &str,
        key: &str,
        value: &str,
    ) -> (String, bool) {
        if self.is_hidden(environment, key, value) {
            let shown = if self.is_fail_closed() {
                format_generic_mask(key)
            } else {
                format_hidden_display(key, value)
            };
            (shown, true)
        } else {
            (value.to_owned(), false)
        }
    }

    pub(super) fn brokered_entry(
        &self,
        environment: &str,
        key: &str,
    ) -> Result<Option<&'a BrokeredKeyEntry>, &'a str> {
        lpm_runner::dotenv::brokered_entry_for_platform(self.brokered, environment, key)
    }

    pub(super) fn brokered_entries(
        &self,
        environment: &str,
    ) -> Result<Option<&'a BTreeMap<String, BrokeredKeyEntry>>, &'a str> {
        self.brokered.environment_entries(environment)
    }

    pub(super) fn taint_patterns(&self) -> Option<Arc<PatternSet>> {
        self.get_taint_patterns().map(Arc::clone)
    }

    pub(super) fn hidden_keys_for_environment(
        &self,
        values_environment: &str,
        values: &HashMap<String, String>,
        overrides_environment: &str,
        overrides: Option<&lpm_vault::PersonalOverrides>,
    ) -> std::collections::BTreeSet<String> {
        let mut hidden = std::collections::BTreeSet::new();
        if !self.is_protected() {
            return hidden;
        }
        for (key, value) in values {
            if self.is_hidden(values_environment, key, value) {
                hidden.insert(key.clone());
            }
        }
        if let Some(overrides) = overrides {
            for (key, value) in &overrides.set {
                if self.is_hidden(overrides_environment, key, value) {
                    hidden.insert(key.clone());
                }
            }
        }
        hidden
    }
}

fn is_key_statically_hidden(
    protection: &EffectiveProtection,
    brokered: &EffectiveBrokered,
    schema: Option<&EnvSchema>,
    environment: &str,
    key: &str,
) -> bool {
    if !protection.is_protected() {
        return false;
    }
    if matches!(protection, EffectiveProtection::FailClosed { .. }) {
        return true;
    }
    if !matches!(
        lpm_runner::dotenv::brokered_entry_for_platform(brokered, environment, key),
        Ok(None)
    ) {
        return true;
    }
    if schema.is_some_and(|schema| schema.is_secret(key)) {
        return true;
    }
    !protection.is_key_public(environment, key)
}

/// Whether a historical entry for `(environment, key)` may not be revealed,
/// using a caller-cached [`PatternSet`] so history scans compile taint
/// patterns at most once per command.
#[expect(
    clippy::too_many_arguments,
    reason = "history classification checks current and pre-rename environment/key pairs and before/after values"
)]
pub(super) fn is_history_entry_hidden(
    protection: &EffectiveProtection,
    brokered: &EffectiveBrokered,
    schema: Option<&EnvSchema>,
    taint_patterns: Option<&PatternSet>,
    environment: &str,
    renamed_environment_from: Option<&str>,
    key: &str,
    renamed_key_from: Option<&str>,
    before: Option<&str>,
    after: Option<&str>,
) -> bool {
    if !protection.is_protected() {
        return false;
    }
    if matches!(protection, EffectiveProtection::FailClosed { .. }) {
        return true;
    }
    let envs = [Some(environment), renamed_environment_from];
    let keys = [Some(key), renamed_key_from];
    for env_name in envs.into_iter().flatten() {
        for key_name in keys.into_iter().flatten() {
            if is_key_statically_hidden(protection, brokered, schema, env_name, key_name) {
                return true;
            }
        }
    }
    if let Some(patterns) = taint_patterns {
        for value in [before, after].into_iter().flatten() {
            if patterns.contains_secret(value.as_bytes()) {
                return true;
            }
        }
    }
    false
}

/// Result of filtering and formatting an environment for `env print`,
/// `env export`, `env print --ci`, or `env export --ci`.
pub(super) struct ProtectedPrintOutput {
    pub(super) rendered: String,
    pub(super) emitted_count: usize,
    pub(super) omitted_keys: Vec<String>,
}

/// Filters hidden and brokered keys out of `vars`, refuses if any required key
/// in `schema` (matching `eval_ctx` and `include_rule`) is hidden, formats
/// `format`, and appends `# KEY=<hidden_form>` comment lines for dotenv and
/// shell formats.
///
/// `brokered_env` is the storage environment that supplied Vault values (which
/// may be `"default"` when `eval_ctx.environment` fell back to `default`). Both
/// `eval_ctx.environment` and `brokered_env` are consulted for brokered keys.
#[expect(
    clippy::too_many_arguments,
    reason = "print/export filtering carries explicit schema, context, format, and brokered inputs"
)]
pub(super) fn format_protected_env_output(
    vars: &HashMap<String, String>,
    protection: &EffectiveProtection,
    brokered: &EffectiveBrokered,
    brokered_env: &str,
    is_hidden: impl Fn(&str, &str) -> bool,
    schema: Option<&EnvSchema>,
    eval_ctx: EvalContext<'_>,
    include_rule: Option<&dyn Fn(&EnvVarRule) -> bool>,
    format: PrintFormat,
    secret_keys: &HashSet<String>,
) -> Result<ProtectedPrintOutput, LpmError> {
    if !protection.is_protected() {
        let (emitted_count, rendered) = if let (Some(schema), Some(keep)) = (schema, include_rule) {
            let mut selected: HashMap<String, String> = HashMap::with_capacity(vars.len());
            for (key, value) in vars {
                if schema.vars.get(key).is_some_and(keep) {
                    selected.insert(key.clone(), value.clone());
                }
            }
            let count = selected.len();
            let rendered =
                lpm_env::try_format_env(&selected, format, secret_keys).map_err(LpmError::Env)?;
            (count, rendered)
        } else {
            (
                vars.len(),
                lpm_env::try_format_env(vars, format, secret_keys).map_err(LpmError::Env)?,
            )
        };
        return Ok(ProtectedPrintOutput {
            rendered,
            emitted_count,
            omitted_keys: Vec::new(),
        });
    }

    let requested_brokered = brokered
        .environment_entries(eval_ctx.environment)
        .map_err(|_| unreadable_brokered_mirror_error())?;
    let fallback_brokered = if brokered_env != eval_ctx.environment {
        brokered
            .environment_entries(brokered_env)
            .map_err(|_| unreadable_brokered_mirror_error())?
    } else {
        None
    };
    let brokered_entry_for_key = |key: &str| {
        requested_brokered
            .and_then(|map| lpm_runner::dotenv::brokered_entry_in_map(map, key))
            .or_else(|| {
                fallback_brokered
                    .and_then(|map| lpm_runner::dotenv::brokered_entry_in_map(map, key))
            })
    };

    // Check required schema keys before omitting hidden values so required_when
    // predicates see the full resolved environment.
    if let Some(schema) = schema {
        let mut schema_keys: Vec<&str> = schema.vars.keys().map(String::as_str).collect();
        schema_keys.sort_unstable();
        for key in schema_keys {
            let rule = &schema.vars[key];
            if let Some(keep) = include_rule
                && !keep(rule)
            {
                continue;
            }
            let required = rule.required
                || rule
                    .required_in
                    .iter()
                    .any(|selector| selector.matches(eval_ctx))
                || rule
                    .required_when
                    .as_ref()
                    .is_some_and(|condition| condition.matches(vars));
            if !required {
                continue;
            }
            let is_brokered = brokered_entry_for_key(key).is_some();
            let is_hidden_value = lpm_runner::dotenv::env_map_get(vars, key)
                .is_some_and(|value| is_hidden(key, value));
            if is_brokered || is_hidden_value {
                return Err(LpmError::env_hidden_required_key_hidden(
                    key.to_owned(),
                    Some(eval_ctx.stage.as_str().to_owned()),
                    format!(
                        "required key '{key}' is hidden by LPM Vault and cannot be printed or exported"
                    ),
                ));
            }
        }
    }

    let mut public_vars: HashMap<String, String> = HashMap::with_capacity(vars.len());
    let mut omitted: Vec<(String, String)> = Vec::new();
    let mut omitted_set: HashSet<String> = HashSet::new();
    let omitted_key = |key: &str| -> String {
        if cfg!(windows) {
            key.to_ascii_uppercase()
        } else {
            key.to_owned()
        }
    };
    for (key, value) in vars {
        if let (Some(schema), Some(keep)) = (schema, include_rule)
            && !schema.vars.get(key).is_some_and(keep)
        {
            continue;
        }
        if let Some(entry) = brokered_entry_for_key(key) {
            let display = if matches!(protection, EffectiveProtection::FailClosed { .. }) {
                format_generic_mask(key)
            } else {
                let context = format_brokered_context(&entry.label);
                let safe_hidden = lpm_common::sanitize_terminal_inline(&entry.hidden_form);
                format!("{safe_hidden} {context}")
            };
            if omitted_set.insert(omitted_key(key)) {
                omitted.push((key.clone(), display));
            }
        } else if is_hidden(key, value) {
            let display = if matches!(protection, EffectiveProtection::FailClosed { .. }) {
                format_generic_mask(key)
            } else {
                format_hidden_display(key, value)
            };
            if omitted_set.insert(omitted_key(key)) {
                omitted.push((key.clone(), display));
            }
        } else {
            public_vars.insert(key.clone(), value.clone());
        }
    }

    for entries in [requested_brokered, fallback_brokered]
        .into_iter()
        .flatten()
    {
        for (key, entry) in entries {
            if let (Some(schema), Some(keep)) = (schema, include_rule)
                && !schema.vars.get(key).is_some_and(keep)
            {
                continue;
            }
            if omitted_set.insert(omitted_key(key)) {
                let context = format_brokered_context(&entry.label);
                let safe_hidden = lpm_common::sanitize_terminal_inline(&entry.hidden_form);
                omitted.push((key.clone(), format!("{safe_hidden} {context}")));
            }
        }
    }
    omitted.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    let emitted_count = public_vars.len();
    let mut rendered =
        lpm_env::try_format_env(&public_vars, format, secret_keys).map_err(LpmError::Env)?;
    if !omitted.is_empty() && matches!(format, PrintFormat::Dotenv | PrintFormat::Shell) {
        for (key, display) in &omitted {
            if !rendered.is_empty() {
                rendered.push('\n');
            }
            let safe_key = lpm_common::sanitize_terminal_inline(key);
            let safe_display = lpm_common::sanitize_terminal_inline(display);
            rendered.push_str("# ");
            rendered.push_str(&safe_key);
            rendered.push('=');
            rendered.push_str(&safe_display);
        }
    }

    let omitted_keys = omitted.into_iter().map(|(key, _)| key).collect();
    Ok(ProtectedPrintOutput {
        rendered,
        emitted_count,
        omitted_keys,
    })
}

/// Prints the stderr notice for keys omitted by `env print` / `env export`.
pub(super) fn note_omitted_hidden_keys(omitted_keys: &[String]) {
    if omitted_keys.is_empty() {
        return;
    }
    let count = omitted_keys.len();
    let noun = if count == 1 { "key" } else { "keys" };
    let safe_keys: Vec<String> = omitted_keys
        .iter()
        .map(|key| lpm_common::sanitize_terminal_inline(key).into_owned())
        .collect();
    eprintln!(
        "lpm: omitted {count} hidden {noun} ({}); they stay in LPM Vault",
        safe_keys.join(", ")
    );
}

/// Formats a safe, secret-free target descriptor for JSON error envelopes.
pub(super) fn safe_destination_target(
    provider: &str,
    account: &str,
    project: &str,
    environment: &str,
) -> String {
    format!(
        "{}/{}/{}/{}",
        lpm_common::sanitize_terminal_inline(provider),
        lpm_common::sanitize_terminal_inline(account),
        lpm_common::sanitize_terminal_inline(project),
        lpm_common::sanitize_terminal_inline(environment),
    )
}

/// Re-reads effective protection fresh for `vault_id` and verifies that at
/// least one destination matching `(kind, provider, project, environment)` is
/// approved before prompting or running pre-send discovery requests.
pub(super) fn require_any_approved_destination_for_vault_id(
    vault_id: &str,
    kind: DestinationKind,
    provider: &str,
    account_fallback: &str,
    project: Option<&str>,
    environment: Option<&str>,
) -> Result<EffectiveProtection, LpmError> {
    let protection = lpm_vault::read_effective_protection_for_vault_id(vault_id)
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    match &protection {
        EffectiveProtection::Unprotected => Ok(protection),
        EffectiveProtection::FailClosed { .. } => Err(
            LpmError::env_hidden_destination_not_approved(Some(safe_destination_target(
                provider,
                account_fallback,
                project.unwrap_or("*"),
                environment.unwrap_or("*"),
            ))),
        ),
        EffectiveProtection::Protected(record) => {
            let matched = record.destinations.iter().any(|dest| {
                dest.kind == kind
                    && dest.provider == provider
                    && project.is_none_or(|p| dest.project == p)
                    && environment.is_none_or(|e| dest.environment == e)
            });
            if matched {
                Ok(protection)
            } else {
                Err(LpmError::env_hidden_destination_not_approved(Some(
                    safe_destination_target(
                        provider,
                        account_fallback,
                        project.unwrap_or("*"),
                        environment.unwrap_or("*"),
                    ),
                )))
            }
        }
    }
}

/// Re-reads effective protection fresh for `vault_id` and verifies that
/// `(kind, provider, account, project, environment)` is approved.
pub(super) fn require_destination_approved_for_vault_id(
    vault_id: &str,
    kind: DestinationKind,
    provider: &str,
    account: &str,
    project: &str,
    environment: &str,
) -> Result<(), LpmError> {
    let protection = lpm_vault::read_effective_protection_for_vault_id(vault_id)
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    check_destination_approved(&protection, kind, provider, account, project, environment)
}

/// Re-reads effective protection fresh for `vault_id` and verifies that every
/// environment in `environments` is approved for `(kind, provider, account, project)`.
pub(super) fn require_destinations_approved_for_vault_id(
    vault_id: &str,
    kind: DestinationKind,
    provider: &str,
    account: &str,
    project: &str,
    environments: &[String],
) -> Result<(), LpmError> {
    let protection = lpm_vault::read_effective_protection_for_vault_id(vault_id)
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    if environments.is_empty() {
        if protection.is_protected() {
            return Err(LpmError::env_hidden_destination_not_approved(Some(
                safe_destination_target(provider, account, project, "*"),
            )));
        }
        return Ok(());
    }
    for environment in environments {
        check_destination_approved(&protection, kind, provider, account, project, environment)?;
    }
    Ok(())
}

pub(super) fn check_destination_approved(
    protection: &EffectiveProtection,
    kind: DestinationKind,
    provider: &str,
    account: &str,
    project: &str,
    environment: &str,
) -> Result<(), LpmError> {
    if protection.is_destination_approved_parts(kind, provider, account, project, environment) {
        return Ok(());
    }
    Err(LpmError::env_hidden_destination_not_approved(Some(
        safe_destination_target(provider, account, project, environment),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_vault::{ApprovedDestination, ProtectionRecord};
    use std::collections::BTreeSet;

    #[test]
    fn format_protected_env_omits_hidden_keys_and_adds_comments_only_for_dotenv_and_shell() {
        let mut record = ProtectionRecord::empty("v_test123");
        record.public.insert(
            "default".to_owned(),
            BTreeSet::from(["APP_NAME".to_owned()]),
        );
        let protection = EffectiveProtection::Protected(record);
        let stripe_val = concat!("sk_", "live_", "0123456789abcdef");
        let vars = HashMap::from([
            ("APP_NAME".to_owned(), "demo".to_owned()),
            ("STRIPE_KEY".to_owned(), stripe_val.to_owned()),
            ("NODE_ENV".to_owned(), "production".to_owned()),
        ]);
        let is_hidden = |key: &str, _val: &str| !protection.is_key_public("default", key);
        let secret_keys = HashSet::new();

        let dotenv = format_protected_env_output(
            &vars,
            &protection,
            &EffectiveBrokered::None,
            "default",
            is_hidden,
            None,
            EvalContext::default(),
            None,
            PrintFormat::Dotenv,
            &secret_keys,
        )
        .expect("dotenv succeeds without required hidden keys");
        assert_eq!(dotenv.emitted_count, 1);
        assert_eq!(dotenv.omitted_keys, vec!["NODE_ENV", "STRIPE_KEY"]);
        assert!(dotenv.rendered.contains("APP_NAME=demo"));
        assert!(dotenv.rendered.contains("# NODE_ENV=[hidden:NODE_ENV]"));
        assert!(dotenv.rendered.contains(&format!(
            "# STRIPE_KEY={}…[hidden]",
            concat!("sk_", "live_")
        )));
        assert!(!dotenv.rendered.contains(stripe_val));
        assert!(!dotenv.rendered.contains("NODE_ENV=production"));

        let json = format_protected_env_output(
            &vars,
            &protection,
            &EffectiveBrokered::None,
            "default",
            is_hidden,
            None,
            EvalContext::default(),
            None,
            PrintFormat::Json,
            &secret_keys,
        )
        .expect("json stays a flat map");
        let parsed: serde_json::Value = serde_json::from_str(&json.rendered).expect("valid json");
        assert_eq!(parsed, serde_json::json!({"APP_NAME": "demo"}));
    }

    #[test]
    fn format_protected_env_fails_when_required_schema_key_is_hidden() {
        let protection = EffectiveProtection::Protected(ProtectionRecord::empty("v_test123"));
        let vars = HashMap::from([(
            "DATABASE_URL".to_owned(),
            "postgres://u:pw@db/app".to_owned(),
        )]);
        let schema: EnvSchema = serde_json::from_value(serde_json::json!({
            "vars": {
                "DATABASE_URL": { "required": true }
            }
        }))
        .expect("schema parses");
        let err = format_protected_env_output(
            &vars,
            &protection,
            &EffectiveBrokered::None,
            "default",
            |_k, _v| true,
            Some(&schema),
            EvalContext {
                environment: "default",
                stage: lpm_env::EnvStage::Development,
                service: None,
            },
            None,
            PrintFormat::Dotenv,
            &HashSet::new(),
        )
        .err()
        .expect("must fail when required key is hidden");
        assert_eq!(err.error_code(), lpm_common::ENV_HIDDEN_REQUIRED_KEY_HIDDEN);
        assert!(matches!(
            err,
            LpmError::EnvHidden(ctx)
                if ctx.key.as_deref() == Some("DATABASE_URL")
                    && ctx.stage.as_deref() == Some("development")
        ));
    }

    #[test]
    fn destination_gate_matches_exact_five_tuple_and_fails_closed() {
        let mut record = ProtectionRecord::empty("v_test123");
        record.destinations.insert(ApprovedDestination {
            kind: DestinationKind::Push,
            provider: "vercel".to_owned(),
            account: "team_123".to_owned(),
            project: "prj_abc".to_owned(),
            environment: "production".to_owned(),
        });
        let protection = EffectiveProtection::Protected(record);
        assert!(
            check_destination_approved(
                &protection,
                DestinationKind::Push,
                "vercel",
                "team_123",
                "prj_abc",
                "production",
            )
            .is_ok()
        );
        let err = check_destination_approved(
            &protection,
            DestinationKind::Push,
            "vercel",
            "team_123",
            "prj_abc",
            "staging",
        )
        .unwrap_err();
        assert_eq!(
            err.error_code(),
            lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
        );
        assert_eq!(
            err.to_string(),
            lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED_MESSAGE
        );

        let fail_closed = EffectiveProtection::FailClosed {
            reason: "missing".to_owned(),
        };
        assert!(
            check_destination_approved(
                &fail_closed,
                DestinationKind::Push,
                "vercel",
                "team_123",
                "prj_abc",
                "production",
            )
            .is_err()
        );
    }

    #[test]
    fn history_entry_fails_closed_when_protection_is_fail_closed_without_taint_patterns() {
        let fail_closed = EffectiveProtection::FailClosed {
            reason: "protection state changed during history reveal".to_owned(),
        };
        assert!(is_history_entry_hidden(
            &fail_closed,
            &EffectiveBrokered::None,
            None,
            None,
            "default",
            None,
            "NEXT_PUBLIC_APP_NAME",
            None,
            Some("before"),
            Some("after"),
        ));
    }

    #[test]
    fn cli_classifier_hides_public_key_marked_in_cross_class_tainted_keys() {
        let mut record = ProtectionRecord::empty("proj-taint");
        record.public.insert(
            "default".to_owned(),
            BTreeSet::from(["PUBLIC_URL".to_owned(), "CLEAN_PUBLIC".to_owned()]),
        );
        let mut dev_vars = HashMap::new();
        dev_vars.insert(
            "PUBLIC_URL".to_owned(),
            "https://example.com/?k=prod_secret_from_excluded_class".to_owned(),
        );
        dev_vars.insert("CLEAN_PUBLIC".to_owned(), "hello".to_owned());

        let mut values = EnvironmentMap::new();
        values.insert("default".to_owned(), dev_vars);
        let all = AllRunEnvironments {
            values,
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: EffectiveProtection::Protected(record),
            brokered: EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: true,
            cross_class_tainted_keys: BTreeSet::from([(
                "default".to_owned(),
                "PUBLIC_URL".to_owned(),
            )]),
        };
        let classifier = ProjectEnvClassifier::new(&all, None);
        let (shown_tainted, tainted_hidden) = classifier.display_entry(
            "default",
            "PUBLIC_URL",
            "https://example.com/?k=prod_secret_from_excluded_class",
        );
        assert!(tainted_hidden);
        assert!(!shown_tainted.contains("prod_secret_from_excluded_class"));

        let (shown_clean, clean_hidden) =
            classifier.display_entry("default", "CLEAN_PUBLIC", "hello");
        assert!(!clean_hidden);
        assert_eq!(shown_clean, "hello");
    }
}
