//! Rules for stored project env values, shared by every reader of them.

use crate::{
    CasingConflict, EnvValidator, EvalContext, PersonalOverrideLayer, PersonalOverrideOrigins,
    ValidationError, ValidationErrorKind, apply_personal_overrides,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use zeroize::Zeroize;

struct ZeroizingSecretMap(HashMap<String, String>);

impl ZeroizingSecretMap {
    fn new(map: HashMap<String, String>) -> Self {
        Self(map)
    }

    fn with_capacity(cap: usize) -> Self {
        Self(HashMap::with_capacity(cap))
    }

    fn insert_secret(&mut self, key: String, value: String) {
        if let Some(mut old) = self.0.insert(key, value) {
            old.zeroize();
        }
    }
}

impl std::ops::Deref for ZeroizingSecretMap {
    type Target = HashMap<String, String>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingSecretMap {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingSecretMap {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
        }
    }
}

fn wipe_stored_check(check: &mut StoredValuesCheck) {
    for error in &mut check.errors {
        error.forget_value();
    }
    for value in check.defaults.values_mut() {
        value.zeroize();
    }
}

/// The environment whose stored values an environment without values of its own uses.
pub const DEFAULT_ENVIRONMENT: &str = "default";

/// Names that make a process run code it wasn't asked to run: libraries the
/// dynamic linker preloads, interpreter options and startup files, the
/// commands Bash runs before a prompt and expands in prompts and `set -x`
/// traces, the options a shell turns on from its environment and the folders
/// zsh loads functions from, the module search paths, profilers and libraries
/// a runtime loads, and the helpers and configuration files Git, SSH, Cargo,
/// npm and Yarn execute. Build settings a project deliberately hands its own
/// toolchain, such as `CC`, `RUSTFLAGS` or `JAVA_HOME`, aren't among them.
///
/// .NET reads each runtime setting as `DOTNET_<name>`, falling back to
/// `CORECLR_<name>` for profilers and `COMPlus_<name>` otherwise, so every
/// spelling is listed.
const CODE_RUNNING_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "DOTNET_STARTUP_HOOKS",
    "DOTNET_ADDITIONAL_DEPS",
    "DOTNET_SHARED_STORE",
    "DOTNET_ENABLE_PROFILING",
    "DOTNET_PROFILER",
    "DOTNET_PROFILER_PATH",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "COR_ENABLE_PROFILING",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "DOTNET_ENABLE_NOTIFICATION_PROFILERS",
    "DOTNET_NOTIFICATION_PROFILERS",
    "CORECLR_ENABLE_NOTIFICATION_PROFILERS",
    "CORECLR_NOTIFICATION_PROFILERS",
    "DOTNET_GCNAME",
    "DOTNET_GCPATH",
    "COMPLUS_GCNAME",
    "COMPLUS_GCPATH",
    "DOTNET_JITNAME",
    "COMPLUS_JITNAME",
    "DOTNET_ALTJITNAME",
    "COMPLUS_ALTJITNAME",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "LUA_INIT",
    "LUA_PATH",
    "LUA_CPATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PROMPT_COMMAND",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "SHELLOPTS",
    "BASHOPTS",
    "FPATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "NPM_CONFIG_GLOBALCONFIG",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_SCRIPT_SHELL",
    "NPM_CONFIG_SHELL",
    "NPM_CONFIG_GIT",
    "NPM_CONFIG_NODE_GYP",
    "NPM_CONFIG_NODE_OPTIONS",
    "YARN_YARN_PATH",
    "YARN_RC_FILENAME",
];

/// Numbered, versioned and per-architecture forms of the names above, such
/// as `GIT_CONFIG_KEY_0`, `LUA_PATH_5_4` and `CORECLR_PROFILER_PATH_64`.
/// `GIT_CONFIG_NOSYSTEM` and the other Git settings that run nothing don't
/// share these prefixes.
const CODE_RUNNING_ENV_PREFIXES: &[&str] = &[
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
    "LUA_INIT_",
    "LUA_PATH_",
    "LUA_CPATH_",
    "DOTNET_PROFILER_PATH_",
    "CORECLR_PROFILER_PATH_",
    "COR_PROFILER_PATH_",
    "DOTNET_NOTIFICATION_PROFILERS_",
    "CORECLR_NOTIFICATION_PROFILERS_",
    "LPM_TS_RUNTIME_",
];

/// Names that describe the process's own environment, which project env
/// never replaces, and the one LPM sets for the processes of a cached task,
/// which says where an `lpm` they start reports what it uses. `COMSPEC` is
/// Windows' command processor, which cmd and Node start for a shell.
const PROCESS_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "LPM_HOME",
    "USER",
    "SHELL",
    "TERM",
    "COMSPEC",
    "LPM_PERSONAL_OVERRIDES_MARKER",
    "LPM_INJECTED_ENV",
    "LPM_CRON",
    "LPM_CRON_ENV_PRELOADED",
    "LPM_CRON_ENV_KEYS",
    "LPM_CRON_ENV_VAULT_KEYS",
    "LPM_CRON_ENV_HIDDEN_KEYS",
    "LPM_CRON_ENV_PROTECTED",
    "LPM_CRON_ENV_PROJECT_DIR",
    "LPM_SESSION_PROXY",
    "LPM_INTERNAL_NESTED_PM_TRANSLATED",
    "LPM_INTERNAL_INJECTED_NODE_PATH",
    "LPM_PM_SWITCHED",
    "LPM_PM_ON_FAIL",
    "LPM_SESSION_LOG_FILE",
];

/// Runtime hooks LPM also removes from the environment a process inherits,
/// even when the person's own shell set them, so no value for one reaches a
/// child. Each is also a name project env can't set. Tool settings such as
/// `NPM_CONFIG_USERCONFIG` or `RUSTC_WRAPPER` stay inherited: CI and
/// toolchains set them on purpose.
pub const INHERITED_RUNTIME_HOOKS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "GIT_SSH_COMMAND",
    "BASH_ENV",
    "ENV",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
];

/// Whether no value for `key` reaches a process, from project env or from
/// the shell LPM was started from, compared without ASCII case.
pub fn is_never_passed(key: &str) -> bool {
    INHERITED_RUNTIME_HOOKS
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
}

/// Whether LPM refuses to pass `key` to a process from project env, compared
/// without case. The runner drops these variables whatever their source and
/// never fills them from schema defaults.
#[inline]
pub fn is_denied_env_var(key: &str) -> bool {
    env_var_runs_code(key)
        || PROCESS_ENV_VARS
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name))
}

/// Whether `key` makes a process run code it wasn't asked to run, compared
/// without ASCII case. Windows compares environment names with an uppercase
/// table that leaves lookalikes such as `ſ` and `ı` distinct from `S` and `I`,
/// so no other folding can reach a process under a denied name.
fn env_var_runs_code(key: &str) -> bool {
    let key = key.as_bytes();
    CODE_RUNNING_ENV_VARS
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name.as_bytes()))
        || CODE_RUNNING_ENV_PREFIXES.iter().any(|prefix| {
            key.len() > prefix.len() && key[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        })
}

/// Whether reading `environment` uses the [`DEFAULT_ENVIRONMENT`]'s stored
/// values, because `environment` has none of its own.
#[inline]
pub fn reads_default_environment(environment: &str, has_own_values: bool) -> bool {
    !has_own_values && environment != DEFAULT_ENVIRONMENT
}

/// What evaluating one environment's stored values at runtime finds.
#[derive(Debug)]
pub struct StoredValuesCheck {
    /// The environment has no stored values of its own, so the
    /// [`DEFAULT_ENVIRONMENT`]'s values were evaluated instead.
    pub reads_default_environment: bool,
    /// Rule violations ordered by key. Unlike the other fields, these can
    /// carry stored values, so callers must not expose them verbatim.
    pub errors: Vec<ValidationError>,
    /// Declared keys without a usable stored value that a schema default fills.
    pub defaults: BTreeMap<String, String>,
    /// Keys the runner never passes to a process, stored or given by a
    /// personal override, ordered by key.
    pub ignored: Vec<String>,
    /// For each of `errors`, in order, whether a personal override caused
    /// it: see [`PersonalOverrideOrigins::attribute`].
    pub from_overrides: Vec<bool>,
    /// The personal overrides that change the environment, ordered: what a
    /// run's notice counts.
    pub applied_overrides: Vec<String>,
}

/// Evaluate the values stored for `environment` the way the runner does at
/// runtime, without project files or the process environment: select the
/// environment's values, reject unusable values, drop denied variables,
/// give declared keys their declared casing where the host ignores case, then
/// apply the schema. Fails where the runner fails: on names that differ only
/// in case on such a host.
pub fn check_stored_values(
    validator: &EnvValidator<'_>,
    environment: &str,
    environments: &BTreeMap<String, HashMap<String, String>>,
) -> Result<StoredValuesCheck, CasingConflict> {
    check_stored_values_with_case_policy(validator, environment, environments, None, cfg!(windows))
}

/// [`check_stored_values`] for what a run on this computer gets: the
/// environment's personal overrides applied over its stored values as layer
/// 4, with each failure they caused named in
/// [`from_overrides`](StoredValuesCheck::from_overrides). An environment's
/// own overrides apply even when it reads the default environment's values.
pub fn check_stored_values_with_overrides(
    validator: &EnvValidator<'_>,
    environment: &str,
    environments: &BTreeMap<String, HashMap<String, String>>,
    overrides: PersonalOverrideLayer<'_>,
) -> Result<StoredValuesCheck, CasingConflict> {
    check_stored_values_with_case_policy(
        validator,
        environment,
        environments,
        Some(overrides),
        cfg!(windows),
    )
}

/// A single proposed change to an environment's stored values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteEdit<'a> {
    Set(&'a str),
    Remove,
}

/// Optional evaluation context and brokered-key knowledge for [`preview_stored_write`].
#[derive(Debug, Clone, Default)]
pub struct WritePreviewOptions<'a> {
    pub overrides: Option<PersonalOverrideLayer<'a>>,
    pub brokered_keys: Option<&'a BTreeSet<String>>,
    pub default_brokered_keys: Option<&'a BTreeSet<String>>,
    pub stage: crate::EnvStage,
    pub service: Option<&'a str>,
}

/// A value-free validation problem attributed to a write preview.
#[derive(Debug, Clone)]
pub struct WritePreviewProblem {
    pub error: ValidationError,
    pub personal_override: bool,
}

/// Result of previewing a proposed single-environment write against a schema.
#[derive(Debug, Clone)]
pub struct WritePreview {
    pub environment: String,
    pub reads_default_environment_before: bool,
    pub reads_default_environment_after: bool,
    /// Keys from `default` (both stored values and brokered bindings) that were
    /// inherited before this write and will no longer be inherited once
    /// `environment` has its own stored entries.
    pub fallback_dropped_keys: Vec<String>,
    /// Blocking problems caused by or directly affecting touched keys.
    /// Every error has its offending value erased (`forget_value()`).
    pub blocking: Vec<WritePreviewProblem>,
    /// Pre-existing or unrelated problems (such as unrelated missing required
    /// keys) that do not block incremental writes.
    pub unrelated: Vec<WritePreviewProblem>,
    /// Touched keys that the runner never passes to processes.
    pub ignored: Vec<String>,
    /// Active brokered keys in `environment` that this write would shadow.
    pub shadowed_brokered: Vec<String>,
}

impl WritePreview {
    pub fn is_blocked(&self) -> bool {
        !self.blocking.is_empty() || !self.shadowed_brokered.is_empty()
    }
}

/// Computes which `default` environment keys (stored values and brokered
/// bindings) stop being inherited when applying `edits` into a previously
/// empty named `environment` (even when no `envSchema` is declared).
pub fn compute_fallback_dropped_keys(
    environment: &str,
    environments: &BTreeMap<String, HashMap<String, String>>,
    edits: &[(&str, WriteEdit<'_>)],
    brokered_keys: &BTreeSet<String>,
    default_brokered_keys: &BTreeSet<String>,
) -> Vec<String> {
    compute_fallback_dropped_keys_env(
        environment,
        environments.get(environment),
        environments.get(DEFAULT_ENVIRONMENT),
        edits,
        brokered_keys,
        default_brokered_keys,
    )
}

/// Like [`compute_fallback_dropped_keys`], operating directly on the target and
/// `default` environment maps without cloning unrelated environments or values.
pub fn compute_fallback_dropped_keys_env(
    environment: &str,
    own: Option<&HashMap<String, String>>,
    default: Option<&HashMap<String, String>>,
    edits: &[(&str, WriteEdit<'_>)],
    brokered_keys: &BTreeSet<String>,
    default_brokered_keys: &BTreeSet<String>,
) -> Vec<String> {
    if environment == DEFAULT_ENVIRONMENT {
        return Vec::new();
    }
    let has_own_before = own.is_some_and(|m| !m.is_empty()) || !brokered_keys.is_empty();
    if !reads_default_environment(environment, has_own_before) {
        return Vec::new();
    }
    let mut after_keys: HashSet<&str> = own
        .into_iter()
        .flat_map(HashMap::keys)
        .map(String::as_str)
        .collect();
    for &(key, edit) in edits {
        match edit {
            WriteEdit::Set(_) => {
                after_keys.insert(key);
            }
            WriteEdit::Remove => {
                after_keys.remove(key);
            }
        }
    }
    let has_own_after = !after_keys.is_empty() || !brokered_keys.is_empty();
    if reads_default_environment(environment, has_own_after) {
        return Vec::new();
    }
    let mut dropped: Vec<String> = default
        .into_iter()
        .flat_map(HashMap::keys)
        .map(String::as_str)
        .chain(default_brokered_keys.iter().map(String::as_str))
        .filter(|key| !after_keys.contains(*key))
        .map(ToOwned::to_owned)
        .collect();
    dropped.sort();
    dropped.dedup();
    dropped
}

/// Preview a proposed batch of edits to `environment` without mutating
/// `environments` or persisting schema defaults.
pub fn preview_stored_write(
    validator: &EnvValidator<'_>,
    environment: &str,
    environments: &BTreeMap<String, HashMap<String, String>>,
    edits: &[(&str, WriteEdit<'_>)],
    options: &WritePreviewOptions<'_>,
) -> Result<WritePreview, CasingConflict> {
    preview_stored_write_env_with_case_policy(
        validator,
        environment,
        environments.get(environment),
        environments.get(DEFAULT_ENVIRONMENT),
        edits,
        options,
        cfg!(windows),
    )
}

/// Like [`preview_stored_write`], accepting only the target and `default`
/// environment maps directly to avoid copying unrelated environments.
pub fn preview_stored_write_env(
    validator: &EnvValidator<'_>,
    environment: &str,
    own: Option<&HashMap<String, String>>,
    default: Option<&HashMap<String, String>>,
    edits: &[(&str, WriteEdit<'_>)],
    options: &WritePreviewOptions<'_>,
) -> Result<WritePreview, CasingConflict> {
    preview_stored_write_env_with_case_policy(
        validator,
        environment,
        own,
        default,
        edits,
        options,
        cfg!(windows),
    )
}

fn preview_stored_write_env_with_case_policy(
    validator: &EnvValidator<'_>,
    environment: &str,
    own: Option<&HashMap<String, String>>,
    default: Option<&HashMap<String, String>>,
    edits: &[(&str, WriteEdit<'_>)],
    options: &WritePreviewOptions<'_>,
    case_insensitive: bool,
) -> Result<WritePreview, CasingConflict> {
    let mut final_edits: BTreeMap<&str, WriteEdit<'_>> = BTreeMap::new();
    for &(key, edit) in edits {
        final_edits.insert(key, edit);
    }
    let touched_keys: BTreeSet<&str> = final_edits.keys().copied().collect();
    let touched_folded: BTreeSet<crate::EnvName> = if case_insensitive {
        touched_keys
            .iter()
            .map(|k| crate::EnvName::new(k))
            .collect()
    } else {
        BTreeSet::new()
    };
    let is_touched = |key: &str| -> bool {
        if case_insensitive {
            touched_folded.contains(&crate::EnvName::new(key))
        } else {
            touched_keys.contains(key)
        }
    };

    let empty_brokered = BTreeSet::new();
    let brokered_keys = options.brokered_keys.unwrap_or(&empty_brokered);
    let default_brokered_keys = options.default_brokered_keys.unwrap_or(&empty_brokered);
    let brokered_folded: BTreeSet<crate::EnvName> = if case_insensitive {
        brokered_keys
            .iter()
            .map(|k| crate::EnvName::new(k))
            .collect()
    } else {
        BTreeSet::new()
    };

    let mut shadowed_brokered: Vec<String> = final_edits
        .iter()
        .filter_map(|(&key, edit)| {
            if matches!(edit, WriteEdit::Set(_))
                && (brokered_keys.contains(key)
                    || (case_insensitive && brokered_folded.contains(&crate::EnvName::new(key))))
            {
                Some(key.to_owned())
            } else {
                None
            }
        })
        .collect();
    shadowed_brokered.sort();
    shadowed_brokered.dedup();

    let mut ignored: Vec<String> = final_edits
        .iter()
        .filter(|&(key, edit)| matches!(edit, WriteEdit::Set(_)) && is_denied_env_var(key))
        .map(|(&key, _)| key.to_owned())
        .collect();
    ignored.sort();
    ignored.dedup();

    let context = EvalContext {
        environment,
        stage: options.stage,
        service: options.service,
    };

    // Evaluate stored values without personal overrides so a valid local
    // override on this machine never masks an invalid shared project write.
    let (mut before, before_groups) = check_stored_env_slice_with_groups(
        validator,
        environment,
        own,
        default,
        None,
        brokered_keys,
        default_brokered_keys,
        context,
        case_insensitive,
        true,
    )?;
    let reads_default_before = before.reads_default_environment;
    let before_signatures: BTreeSet<(String, String)> =
        before.errors.iter().map(problem_signature).collect();
    wipe_stored_check(&mut before);

    let mut candidate_own = ZeroizingSecretMap::new(own.cloned().unwrap_or_default());
    for (&key, &edit) in &final_edits {
        match edit {
            WriteEdit::Set(value) => {
                candidate_own.insert_secret(key.to_owned(), value.to_owned());
            }
            WriteEdit::Remove => {
                if let Some(mut old) = candidate_own.remove(key) {
                    old.zeroize();
                }
            }
        }
    }

    let after_default = if environment == DEFAULT_ENVIRONMENT {
        Some(&*candidate_own)
    } else {
        default
    };
    let (mut after, after_groups) = check_stored_env_slice_with_groups(
        validator,
        environment,
        Some(&*candidate_own),
        after_default,
        None,
        brokered_keys,
        default_brokered_keys,
        context,
        case_insensitive,
        true,
    )?;

    let fallback_dropped_keys = if reads_default_before && !after.reads_default_environment {
        let mut dropped: Vec<String> = default
            .into_iter()
            .flat_map(HashMap::keys)
            .map(String::as_str)
            .chain(default_brokered_keys.iter().map(String::as_str))
            .filter(|key| !candidate_own.contains_key(*key))
            .map(ToOwned::to_owned)
            .collect();
        dropped.sort();
        dropped.dedup();
        dropped
    } else {
        Vec::new()
    };

    for value in after.defaults.values_mut() {
        value.zeroize();
    }

    let schema = validator.schema();
    let mut blocking = Vec::new();
    let mut unrelated = Vec::new();
    for (mut error, from_override) in after.errors.into_iter().zip(after.from_overrides) {
        error.forget_value();
        let sig = problem_signature(&error);
        let newly_introduced = !before_signatures.contains(&sig);
        let is_blocking = classify_preview_problem(
            &error,
            newly_introduced,
            &before_groups,
            &after_groups,
            schema,
            &is_touched,
        );
        let problem = WritePreviewProblem {
            error,
            personal_override: from_override,
        };
        if is_blocking {
            blocking.push(problem);
        } else {
            unrelated.push(problem);
        }
    }

    Ok(WritePreview {
        environment: environment.to_owned(),
        reads_default_environment_before: reads_default_before,
        reads_default_environment_after: after.reads_default_environment,
        fallback_dropped_keys,
        blocking,
        unrelated,
        ignored,
        shadowed_brokered,
    })
}

fn classify_preview_problem(
    error: &ValidationError,
    newly_introduced: bool,
    before_groups: &BTreeMap<String, BTreeSet<String>>,
    after_groups: &BTreeMap<String, BTreeSet<String>>,
    schema: &crate::EnvSchema,
    is_touched: &impl Fn(&str) -> bool,
) -> bool {
    if error.key == "envSchema" && matches!(error.kind, ValidationErrorKind::InvalidRule { .. }) {
        return true;
    }
    if let ValidationErrorKind::GroupViolation { group, mode } = &error.kind {
        let before_set = before_groups.get(group);
        let after_set = after_groups.get(group);
        let membership_changed = before_set != after_set;
        let regressed = membership_changed
            && group_edit_regressed(
                *mode,
                before_set.map_or(0, BTreeSet::len),
                after_set.map_or(0, BTreeSet::len),
            );
        return (newly_introduced || regressed)
            && (is_touched(&error.key)
                || schema
                    .groups
                    .get(group)
                    .is_some_and(|g| g.vars.iter().any(|v| is_touched(v))));
    }
    if is_touched(&error.key) {
        return true;
    }
    if newly_introduced {
        return match &error.kind {
            ValidationErrorKind::Missing => schema
                .vars
                .get(&error.key)
                .and_then(|rule| rule.required_when.as_ref())
                .is_some_and(|cond| is_touched(cond.variable())),
            _ => false,
        };
    }
    false
}

/// Preview proposed personal override edits against the effective environment
/// (`stored` + `candidate_overrides`) without mutating inputs.
#[allow(clippy::too_many_arguments)]
pub fn preview_override_write(
    validator: &EnvValidator<'_>,
    environment: &str,
    environments: &BTreeMap<String, HashMap<String, String>>,
    current_overrides: PersonalOverrideLayer<'_>,
    candidate_overrides: PersonalOverrideLayer<'_>,
    touched_keys: &BTreeSet<String>,
    brokered_keys: &BTreeSet<String>,
    default_brokered_keys: &BTreeSet<String>,
    stage: crate::EnvStage,
    service: Option<&str>,
) -> Result<WritePreview, CasingConflict> {
    preview_override_write_env(
        validator,
        environment,
        environments.get(environment),
        environments.get(DEFAULT_ENVIRONMENT),
        current_overrides,
        candidate_overrides,
        touched_keys,
        brokered_keys,
        default_brokered_keys,
        stage,
        service,
    )
}

/// Like [`preview_override_write`], accepting only the target and `default`
/// environment maps directly to avoid copying unrelated environments.
#[allow(clippy::too_many_arguments)]
pub fn preview_override_write_env(
    validator: &EnvValidator<'_>,
    environment: &str,
    own: Option<&HashMap<String, String>>,
    default: Option<&HashMap<String, String>>,
    current_overrides: PersonalOverrideLayer<'_>,
    candidate_overrides: PersonalOverrideLayer<'_>,
    touched_keys: &BTreeSet<String>,
    brokered_keys: &BTreeSet<String>,
    default_brokered_keys: &BTreeSet<String>,
    stage: crate::EnvStage,
    service: Option<&str>,
) -> Result<WritePreview, CasingConflict> {
    let case_insensitive = cfg!(windows);
    let touched_folded: BTreeSet<crate::EnvName> = if case_insensitive {
        touched_keys
            .iter()
            .map(|k| crate::EnvName::new(k))
            .collect()
    } else {
        BTreeSet::new()
    };
    let is_touched = |key: &str| -> bool {
        if case_insensitive {
            touched_folded.contains(&crate::EnvName::new(key))
        } else {
            touched_keys.contains(key)
        }
    };
    let has_own = own.is_some_and(|values| !values.is_empty()) || !brokered_keys.is_empty();
    let reads_default = reads_default_environment(environment, has_own);
    let effective_brokered = if reads_default {
        default_brokered_keys
    } else {
        brokered_keys
    };
    let effective_brokered_folded: BTreeSet<crate::EnvName> = if case_insensitive {
        effective_brokered
            .iter()
            .map(|k| crate::EnvName::new(k))
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut shadowed_brokered: Vec<String> = touched_keys
        .iter()
        .filter(|key| {
            candidate_overrides.set.contains_key(*key)
                && (effective_brokered.contains(*key)
                    || (case_insensitive
                        && effective_brokered_folded.contains(&crate::EnvName::new(key))))
        })
        .cloned()
        .collect();
    shadowed_brokered.sort();
    shadowed_brokered.dedup();

    let mut ignored: Vec<String> = touched_keys
        .iter()
        .filter(|key| candidate_overrides.set.contains_key(*key) && is_denied_env_var(key))
        .cloned()
        .collect();
    ignored.sort();
    ignored.dedup();

    let context = EvalContext {
        environment,
        stage,
        service,
    };
    let (mut before, before_groups) = check_stored_env_slice_with_groups(
        validator,
        environment,
        own,
        default,
        Some(current_overrides),
        brokered_keys,
        default_brokered_keys,
        context,
        case_insensitive,
        true,
    )?;
    let reads_default_before = before.reads_default_environment;
    let before_signatures: BTreeSet<(String, String)> =
        before.errors.iter().map(problem_signature).collect();
    wipe_stored_check(&mut before);

    let (mut after, after_groups) = check_stored_env_slice_with_groups(
        validator,
        environment,
        own,
        default,
        Some(candidate_overrides),
        brokered_keys,
        default_brokered_keys,
        context,
        case_insensitive,
        true,
    )?;
    for value in after.defaults.values_mut() {
        value.zeroize();
    }

    let schema = validator.schema();
    let mut blocking = Vec::new();
    let mut unrelated = Vec::new();
    for (mut error, from_override) in after.errors.into_iter().zip(after.from_overrides) {
        error.forget_value();
        let sig = problem_signature(&error);
        let newly_introduced = !before_signatures.contains(&sig);
        let is_blocking = classify_preview_problem(
            &error,
            newly_introduced,
            &before_groups,
            &after_groups,
            schema,
            &is_touched,
        );
        let problem = WritePreviewProblem {
            error,
            personal_override: from_override,
        };
        if is_blocking {
            blocking.push(problem);
        } else {
            unrelated.push(problem);
        }
    }

    Ok(WritePreview {
        environment: environment.to_owned(),
        reads_default_environment_before: reads_default_before,
        reads_default_environment_after: after.reads_default_environment,
        fallback_dropped_keys: Vec::new(),
        blocking,
        unrelated,
        ignored,
        shadowed_brokered,
    })
}

fn problem_signature(error: &ValidationError) -> (String, String) {
    let kind_tag = match &error.kind {
        ValidationErrorKind::Missing => "missing".to_owned(),
        ValidationErrorKind::Empty => "empty".to_owned(),
        ValidationErrorKind::InvalidValue => "invalid_value".to_owned(),
        ValidationErrorKind::InvalidVariableName => "invalid_variable_name".to_owned(),
        ValidationErrorKind::InvalidFormat { expected, .. } => format!("format:{expected}"),
        ValidationErrorKind::PatternMismatch { pattern, .. } => format!("pattern:{pattern}"),
        ValidationErrorKind::NotInEnum { .. } => "enum".to_owned(),
        ValidationErrorKind::ConstraintViolation { constraint } => {
            format!("constraint:{constraint}")
        }
        ValidationErrorKind::GroupViolation { group, mode } => format!("group:{group}:{mode:?}"),
        ValidationErrorKind::InvalidRule { message } => format!("invalid_rule:{message}"),
        ValidationErrorKind::InvalidPattern { pattern, .. } => format!("invalid_pattern:{pattern}"),
        ValidationErrorKind::InvalidEnvironmentName { canonical, .. } => {
            format!("invalid_env:{canonical}")
        }
    };
    (error.key.clone(), kind_tag)
}

fn check_stored_values_with_case_policy(
    validator: &EnvValidator<'_>,
    environment: &str,
    environments: &BTreeMap<String, HashMap<String, String>>,
    overrides: Option<PersonalOverrideLayer<'_>>,
    case_insensitive: bool,
) -> Result<StoredValuesCheck, CasingConflict> {
    let empty_brokered = BTreeSet::new();
    let context = EvalContext {
        environment,
        ..Default::default()
    };
    check_stored_env_slice(
        validator,
        environment,
        environments.get(environment),
        environments.get(DEFAULT_ENVIRONMENT),
        overrides,
        &empty_brokered,
        &empty_brokered,
        context,
        case_insensitive,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_stored_env_slice(
    validator: &EnvValidator<'_>,
    environment: &str,
    own: Option<&HashMap<String, String>>,
    default: Option<&HashMap<String, String>>,
    overrides: Option<PersonalOverrideLayer<'_>>,
    env_brokered: &BTreeSet<String>,
    default_brokered: &BTreeSet<String>,
    context: EvalContext<'_>,
    case_insensitive: bool,
) -> Result<StoredValuesCheck, CasingConflict> {
    check_stored_env_slice_with_groups(
        validator,
        environment,
        own,
        default,
        overrides,
        env_brokered,
        default_brokered,
        context,
        case_insensitive,
        false,
    )
    .map(|(check, _)| check)
}

fn group_edit_regressed(
    mode: crate::VarGroupMode,
    before_present: usize,
    after_present: usize,
) -> bool {
    match mode {
        crate::VarGroupMode::ExactlyOne => {
            !(before_present > 1 && after_present < before_present && after_present >= 1)
        }
        crate::VarGroupMode::AllOrNone => after_present == before_present,
        crate::VarGroupMode::AtLeastOne => true,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_stored_env_slice_with_groups(
    validator: &EnvValidator<'_>,
    environment: &str,
    own: Option<&HashMap<String, String>>,
    default: Option<&HashMap<String, String>>,
    overrides: Option<PersonalOverrideLayer<'_>>,
    env_brokered: &BTreeSet<String>,
    default_brokered: &BTreeSet<String>,
    context: EvalContext<'_>,
    case_insensitive: bool,
    collect_groups: bool,
) -> Result<(StoredValuesCheck, BTreeMap<String, BTreeSet<String>>), CasingConflict> {
    let has_own = own.is_some_and(|values| !values.is_empty()) || !env_brokered.is_empty();
    let reads_default = reads_default_environment(environment, has_own);
    let stored = if reads_default { default } else { own };
    let active_brokered = if reads_default {
        default_brokered
    } else {
        env_brokered
    };
    let active_brokered_folded: BTreeSet<crate::EnvName> = if case_insensitive {
        active_brokered
            .iter()
            .map(|k| crate::EnvName::new(k))
            .collect()
    } else {
        BTreeSet::new()
    };
    if case_insensitive {
        let mut stored_names = BTreeSet::new();
        for key in stored.into_iter().flat_map(HashMap::keys) {
            if !stored_names.insert(crate::EnvName::new(key)) {
                return Err(CasingConflict::Stored(key.clone()));
            }
        }
    }
    let empty = HashMap::new();
    let stored = stored.unwrap_or(&empty);
    let (selected, origins) = match overrides.filter(|overrides| !overrides.is_empty()) {
        Some(overrides) => {
            let origins = PersonalOverrideOrigins::changing(stored, overrides, case_insensitive);
            let mut applied = stored.clone();
            apply_personal_overrides(&mut applied, overrides, case_insensitive);
            (Cow::Owned(applied), origins)
        }
        None => (Cow::Borrowed(stored), PersonalOverrideOrigins::default()),
    };
    let schema = validator.schema();
    let mut values = ZeroizingSecretMap::with_capacity(selected.len());
    let mut ignored = Vec::new();
    let mut errors = Vec::new();
    let mut take = |key: String, mut value: String| {
        // The runner rejects a NUL anywhere before it drops denied variables.
        let unusable = value.as_bytes().contains(&0);
        let denied = is_denied_env_var(&key);
        if unusable && (denied || !schema.vars.contains_key(&key)) {
            errors.push(ValidationError {
                key: key.clone(),
                kind: ValidationErrorKind::InvalidValue,
                description: None,
                is_secret: false,
            });
        }
        if denied {
            value.zeroize();
            ignored.push(key);
        } else if !unusable || schema.vars.contains_key(&key) {
            values.insert_secret(key, value);
        } else {
            value.zeroize();
        }
    };
    // The values the overrides were applied to are this check's own to move.
    match selected {
        Cow::Owned(selected) => selected
            .into_iter()
            .for_each(|(key, value)| take(key, value)),
        Cow::Borrowed(selected) => selected
            .iter()
            .for_each(|(key, value)| take(key.clone(), value.clone())),
    }
    ignored.sort_unstable();
    if case_insensitive {
        crate::align_declared_casing(&mut values, schema)?;
    }
    // Declared keys a default can fill, and whether each held an empty value.
    let unset = schema
        .vars
        .keys()
        .filter_map(|key| match values.get(key) {
            None => Some((key.as_str(), false)),
            Some(value) if value.is_empty() => Some((key.as_str(), true)),
            Some(_) => None,
        })
        .collect::<HashMap<_, _>>();
    errors.extend(validator.validate_with_brokered_policy(
        &mut values,
        context,
        |key| !is_denied_env_var(key),
        |key| {
            active_brokered.contains(key)
                || (case_insensitive && active_brokered_folded.contains(&crate::EnvName::new(key)))
        },
    ));
    errors.sort_by(|a, b| a.key.cmp(&b.key));
    let defaults = schema
        .vars
        .keys()
        .filter_map(|key| {
            let was_empty = *unset.get(key.as_str())?;
            let value = values.get(key)?;
            (!was_empty || !value.is_empty()).then(|| (key.clone(), value.clone()))
        })
        .collect();
    let overrides = overrides.unwrap_or(PersonalOverrideLayer {
        set: &empty,
        unset: &[],
    });
    let from_overrides = origins.attribute(&errors, &values, overrides, |name, before| {
        validator.has_value_after_defaults(name, before, context)
    });
    for (error, caused) in errors.iter_mut().zip(&from_overrides) {
        if *caused {
            error.forget_value();
        }
    }
    let mut group_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if collect_groups {
        for (group_name, group) in &schema.groups {
            let mut present = BTreeSet::new();
            for member in &group.vars {
                let has_value = values.get(member).is_some_and(|v| !v.is_empty());
                let has_brokered = active_brokered.contains(member)
                    || (case_insensitive
                        && active_brokered_folded.contains(&crate::EnvName::new(member)));
                if has_value || has_brokered {
                    present.insert(member.clone());
                }
            }
            group_members.insert(group_name.clone(), present);
        }
    }
    let applied_overrides = origins.names().into_iter().map(str::to_owned).collect();
    Ok((
        StoredValuesCheck {
            reads_default_environment: reads_default,
            errors,
            defaults,
            ignored,
            from_overrides,
            applied_overrides,
        },
        group_members,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtered_values_cannot_hide_casing_collisions() {
        let schema: crate::EnvSchema = serde_json::from_str(r#"{"vars":{"TOKEN":{}}}"#).unwrap();
        let validator = EnvValidator::new(&schema);
        for (upper, lower, value) in [
            ("NODE_OPTIONS", "node_options", "x"),
            ("UNDECLARED", "undeclared", "\0"),
        ] {
            let stored = environments(&[("default", &[(upper, value), (lower, value)])]);
            for environment in ["default", "production"] {
                assert!(matches!(
                    check_stored_values_with_case_policy(
                        &validator,
                        environment,
                        &stored,
                        None,
                        true
                    ),
                    Err(CasingConflict::Stored(_))
                ));
            }
            assert!(
                check_stored_values_with_case_policy(&validator, "default", &stored, None, false)
                    .is_ok()
            );
        }
    }

    #[test]
    fn denied_variables_match_without_case_and_ordinary_names_pass() {
        assert!(is_denied_env_var("NODE_OPTIONS"));
        assert!(is_denied_env_var("node_options"));
        assert!(is_denied_env_var("Path"));
        assert!(is_denied_env_var("ComSpec"));
        assert!(!is_denied_env_var("NODE_ENV"));
        assert!(!is_denied_env_var("DATABASE_URL"));
    }

    /// Names that make a process run code it wasn't asked to run, beyond
    /// the dynamic linker's: interpreter options and startup files, the
    /// commands Bash runs around a prompt and in a trace, module search
    /// paths, and the helpers Git, SSH, Cargo and npm execute.
    const CODE_RUNNING: &[&str] = &[
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "NODE_PATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PERLLIB",
        "GIT_SSH",
        "GIT_PROXY_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_EXEC_PATH",
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_12",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "NPM_CONFIG_GLOBALCONFIG",
        "NPM_CONFIG_USERCONFIG",
        "NPM_CONFIG_SCRIPT_SHELL",
        "NPM_CONFIG_NODE_OPTIONS",
        "ZDOTDIR",
        "PROMPT_COMMAND",
        "PS0",
        "PS1",
        "PS2",
        "PS4",
        "SHELLOPTS",
        "BASHOPTS",
        "FPATH",
        "DOTNET_STARTUP_HOOKS",
        "CORECLR_ENABLE_PROFILING",
        "COR_ENABLE_PROFILING",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "LUA_INIT",
        "LUA_INIT_5_4",
        "LUA_PATH",
        "LUA_PATH_5_4",
        "LUA_CPATH",
        "LUA_CPATH_5_3",
        "DOTNET_ADDITIONAL_DEPS",
        "DOTNET_SHARED_STORE",
        "DOTNET_ENABLE_PROFILING",
        "DOTNET_PROFILER",
        "DOTNET_PROFILER_PATH",
        "DOTNET_PROFILER_PATH_64",
        "CORECLR_PROFILER",
        "CORECLR_PROFILER_PATH",
        "CORECLR_PROFILER_PATH_ARM64",
        "COR_PROFILER",
        "COR_PROFILER_PATH",
        "COR_PROFILER_PATH_32",
        "DOTNET_ENABLE_NOTIFICATION_PROFILERS",
        "DOTNET_NOTIFICATION_PROFILERS",
        "DOTNET_NOTIFICATION_PROFILERS_ARM64",
        "CORECLR_ENABLE_NOTIFICATION_PROFILERS",
        "CORECLR_NOTIFICATION_PROFILERS",
        "CORECLR_NOTIFICATION_PROFILERS_64",
        "DOTNET_GCName",
        "DOTNET_GCPath",
        "COMPlus_GCName",
        "COMPlus_GCPath",
        "DOTNET_JitName",
        "COMPlus_JitName",
        "DOTNET_AltJitName",
        "COMPlus_AltJitName",
        "NPM_CONFIG_NODE_GYP",
        "NPM_CONFIG_GIT",
        "NPM_CONFIG_SHELL",
        "GIT_TEMPLATE_DIR",
        "YARN_YARN_PATH",
        "YARN_RC_FILENAME",
    ];

    #[test]
    fn names_that_make_a_process_run_other_code_are_denied_in_any_case() {
        for name in CODE_RUNNING {
            assert!(is_denied_env_var(name), "{name}");
            assert!(is_denied_env_var(&name.to_ascii_lowercase()), "{name}");
        }
    }

    #[test]
    fn names_ordinary_projects_set_stay_usable() {
        for name in [
            "JAVA_HOME",
            "CARGO_HOME",
            "GEM_HOME",
            "GEM_PATH",
            "RUSTFLAGS",
            "GOFLAGS",
            "CC",
            "CXX",
            "AR",
            "LD",
            "NPM_CONFIG_REGISTRY",
            "NPM_CONFIG_CACHE",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_EXTRA_CA_CERTS",
            "GIT_EDITOR",
            "GIT_SEQUENCE_EDITOR",
            "PAGER",
            "GIT_PAGER",
            "TMPDIR",
            "TEMP",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_SSH_VARIANT",
            "SSH_AUTH_SOCK",
            "CLASSPATH_PREFIX",
            "LUA_VERSION",
            "DOTNET_ROOT",
            "DOTNET_ENVIRONMENT",
            "DOTNET_CLI_TELEMETRY_OPTOUT",
            "DOTNET_gcServer",
            "YARN_ENABLE_IMMUTABLE_INSTALLS",
            "NPM_CONFIG_GIT_TAG_VERSION",
            "PROMPT",
            "SYSTEM_PROMPT",
            "PS3",
        ] {
            assert!(!is_denied_env_var(name), "{name}");
        }
    }

    #[test]
    fn a_stored_code_running_name_is_ignored_and_never_satisfies_a_rule() {
        let schema: crate::EnvSchema =
            serde_json::from_str(r#"{"vars":{"CLASSPATH":{"required":true}}}"#).unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[(
            "default",
            &[
                ("CLASSPATH", "evil.jar"),
                ("GIT_CONFIG_KEY_0", "core.sshCommand"),
            ],
        )]);
        let check = check_stored_values(&validator, "default", &stored).unwrap();
        assert_eq!(check.ignored, ["CLASSPATH", "GIT_CONFIG_KEY_0"]);
        assert_eq!(codes(&check), [("CLASSPATH", "missing")]);
    }

    fn environments(
        entries: &[(&str, &[(&str, &str)])],
    ) -> BTreeMap<String, HashMap<String, String>> {
        entries
            .iter()
            .map(|(name, values)| {
                let values = values
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect();
                ((*name).to_owned(), values)
            })
            .collect()
    }

    fn codes(check: &StoredValuesCheck) -> Vec<(&str, &'static str)> {
        check
            .errors
            .iter()
            .map(|error| {
                let code = match error.kind {
                    ValidationErrorKind::Missing => "missing",
                    ValidationErrorKind::InvalidFormat { .. } => "format",
                    ValidationErrorKind::InvalidValue => "value",
                    ValidationErrorKind::GroupViolation { .. } => "group",
                    ValidationErrorKind::ConstraintViolation { .. } => "constraint",
                    _ => "other",
                };
                (error.key.as_str(), code)
            })
            .collect()
    }

    #[test]
    fn stored_values_are_checked_with_scoped_rules_and_defaults_for_their_environment() {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{"vars":{
                "API_TOKEN":{"secret":true,"requiredIn":[{"environment":["production"]}]},
                "PORT":{"format":"port","default":"3000"},
                "LOG_LEVEL":{"default":"info","defaultsIn":[{"when":{"environment":["production"]},"value":"warn"}]},
                "WORKERS":{"format":"integer","min":"1"}
            }}"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[
            ("default", &[("PORT", "not-a-port"), ("WORKERS", "0")]),
            (
                "production",
                &[("PORT", "8080"), ("NODE_OPTIONS", "--inspect")],
            ),
        ]);

        let default = check_stored_values(&validator, "default", &stored).unwrap();
        assert!(!default.reads_default_environment);
        assert_eq!(
            codes(&default),
            [("PORT", "format"), ("WORKERS", "constraint")]
        );
        assert_eq!(
            default.defaults,
            BTreeMap::from([("LOG_LEVEL".to_owned(), "info".to_owned())])
        );
        assert!(default.ignored.is_empty());

        let production = check_stored_values(&validator, "production", &stored).unwrap();
        assert!(!production.reads_default_environment);
        assert_eq!(codes(&production), [("API_TOKEN", "missing")]);
        assert_eq!(
            production.defaults,
            BTreeMap::from([("LOG_LEVEL".to_owned(), "warn".to_owned())])
        );
        assert_eq!(production.ignored, ["NODE_OPTIONS"]);
    }

    #[test]
    fn an_environment_without_stored_values_is_checked_with_the_default_environments_values() {
        let schema: crate::EnvSchema =
            serde_json::from_str(r#"{"vars":{"DATABASE_URL":{"required":true,"format":"url"}}}"#)
                .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[
            ("default", &[("DATABASE_URL", "https://db.example.com")]),
            ("staging", &[]),
        ]);
        for environment in ["staging", "preview"] {
            let check = check_stored_values(&validator, environment, &stored).unwrap();
            assert!(check.reads_default_environment, "{environment}");
            assert!(check.errors.is_empty(), "{environment}: {:?}", check.errors);
        }
        let empty = environments(&[("staging", &[])]);
        let check = check_stored_values(&validator, "staging", &empty).unwrap();
        assert!(check.reads_default_environment);
        assert_eq!(codes(&check), [("DATABASE_URL", "missing")]);
    }

    #[test]
    fn denied_and_unusable_stored_values_never_satisfy_rules() {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{"vars":{"NODE_OPTIONS":{"required":true},"TOKEN":{},"OTHER":{}},
                "groups":{"credentials":{"mode":"exactlyOne","vars":["TOKEN","OTHER"]}}}"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[(
            "default",
            &[
                ("NODE_OPTIONS", "--require hook"),
                ("TOKEN", "a\0b"),
                ("UNDECLARED", "x\0y"),
                ("OTHER", "set"),
            ],
        )]);
        let check = check_stored_values(&validator, "default", &stored).unwrap();
        assert_eq!(check.ignored, ["NODE_OPTIONS"]);
        assert_eq!(
            codes(&check),
            [
                ("NODE_OPTIONS", "missing"),
                ("OTHER", "group"),
                ("TOKEN", "value"),
                ("TOKEN", "group"),
                ("UNDECLARED", "value"),
            ]
        );
    }

    #[test]
    fn a_denied_variable_with_an_unusable_value_still_fails() {
        let schema: crate::EnvSchema = serde_json::from_str(r#"{"vars":{"TOKEN":{}}}"#).unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("default", &[("NODE_OPTIONS", "a\0b"), ("TOKEN", "ok")])]);
        let check = check_stored_values(&validator, "default", &stored).unwrap();
        assert_eq!(codes(&check), [("NODE_OPTIONS", "value")]);
        assert_eq!(check.ignored, ["NODE_OPTIONS"]);
    }

    #[test]
    fn hosts_that_ignore_case_check_a_value_under_its_declared_spelling() {
        let schema: crate::EnvSchema =
            serde_json::from_str(r#"{"vars":{"PORT":{"format":"port","default":"3000"}}}"#)
                .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("default", &[("port", "invalid")])]);
        let insensitive =
            check_stored_values_with_case_policy(&validator, "default", &stored, None, true)
                .unwrap();
        assert_eq!(codes(&insensitive), [("PORT", "format")]);
        assert!(insensitive.defaults.is_empty());
        let sensitive =
            check_stored_values_with_case_policy(&validator, "default", &stored, None, false)
                .unwrap();
        assert!(sensitive.errors.is_empty());
        assert_eq!(
            sensitive.defaults,
            BTreeMap::from([("PORT".to_owned(), "3000".to_owned())])
        );

        let ambiguous = environments(&[("default", &[("port", "1"), ("PORT", "2")])]);
        assert!(matches!(
            check_stored_values_with_case_policy(&validator, "default", &ambiguous, None, true),
            Err(CasingConflict::Stored(_))
        ));
    }

    #[test]
    fn only_a_named_environment_without_values_reads_the_default_environment() {
        assert!(reads_default_environment("production", false));
        assert!(!reads_default_environment("production", true));
        assert!(!reads_default_environment(DEFAULT_ENVIRONMENT, false));
        assert!(!reads_default_environment(DEFAULT_ENVIRONMENT, true));
    }

    fn personal(set: &[(&str, &str)], unset: &[&str]) -> (HashMap<String, String>, Vec<String>) {
        (
            set.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            unset.iter().map(|name| (*name).to_owned()).collect(),
        )
    }

    fn effective(
        schema: &str,
        environment: &str,
        stored: &BTreeMap<String, HashMap<String, String>>,
        overrides: &(HashMap<String, String>, Vec<String>),
        case_insensitive: bool,
    ) -> StoredValuesCheck {
        let schema: crate::EnvSchema = serde_json::from_str(schema).unwrap();
        let validator = EnvValidator::new(&schema);
        check_stored_values_with_case_policy(
            &validator,
            environment,
            stored,
            Some(PersonalOverrideLayer {
                set: &overrides.0,
                unset: &overrides.1,
            }),
            case_insensitive,
        )
        .expect("no casing conflict")
    }

    /// The keys of the errors a personal override caused.
    fn blamed(check: &StoredValuesCheck) -> Vec<&str> {
        assert_eq!(check.from_overrides.len(), check.errors.len());
        check
            .errors
            .iter()
            .zip(&check.from_overrides)
            .filter(|(_, caused)| **caused)
            .map(|(error, _)| error.key.as_str())
            .collect()
    }

    #[test]
    fn an_error_an_override_caused_keeps_none_of_its_value() {
        let stored = environments(&[("default", &[("API_URL", "https://team.example")])]);
        let check = effective(
            r#"{"vars":{"API_URL":{"format":"url"}}}"#,
            "default",
            &stored,
            &(
                HashMap::from([("API_URL".to_owned(), "fixture-not-a-url".to_owned())]),
                Vec::new(),
            ),
            false,
        );

        assert_eq!(blamed(&check), ["API_URL"]);
        let shown = format!("{} {:?}", check.errors[0], check);
        assert!(!shown.contains("fixture-not-a-url"), "{shown}");
        assert!(shown.contains("API_URL"), "{shown}");
    }

    #[test]
    fn a_group_an_override_broke_blames_it_for_each_member() {
        let stored = environments(&[("default", &[("PRIMARY", "team")])]);
        let check = effective(
            r#"{"vars":{"PRIMARY":{},"FALLBACK":{}},"groups":{"database":{"mode":"exactlyOne","vars":["PRIMARY","FALLBACK"]}}}"#,
            "default",
            &stored,
            &personal(&[], &["PRIMARY"]),
            false,
        );
        assert_eq!(blamed(&check), ["FALLBACK", "PRIMARY"]);
    }

    #[test]
    fn a_group_counts_the_default_a_member_would_have_had_without_its_override() {
        let pair = |a: &str| {
            format!(
                r#"{{"vars":{{"A":{a},"B":{{}}}},"groups":{{"pair":{{"mode":"allOrNone","vars":["A","B"]}}}}}}"#
            )
        };
        let mine = personal(&[("A", "mine")], &[]);

        let absent = environments(&[("default", &[("OTHER", "team")])]);
        let check = effective(
            &pair(r#"{"default":"x"}"#),
            "default",
            &absent,
            &mine,
            false,
        );
        assert_eq!(codes(&check), [("A", "group"), ("B", "group")]);
        assert!(
            blamed(&check).is_empty(),
            "the default gave A a value, so the group failed before the override too"
        );

        let empty = environments(&[("default", &[("A", "")])]);
        let check = effective(&pair(r#"{"default":"x"}"#), "default", &empty, &mine, false);
        assert_eq!(codes(&check), [("A", "group"), ("B", "group")]);
        assert!(
            blamed(&check).is_empty(),
            "the default fills an empty A too"
        );

        let check = effective(
            &pair(r#"{"default":"x","empty":"allow"}"#),
            "default",
            &empty,
            &mine,
            false,
        );
        assert_eq!(
            blamed(&check),
            ["A", "B"],
            "an empty A the schema allows keeps no default, so the group held before"
        );
    }

    #[test]
    fn an_unset_that_lets_a_default_fill_a_member_breaks_its_group() {
        let stored = environments(&[("default", &[("A", "1"), ("B", "")])]);
        let check = effective(
            r#"{"vars":{"A":{},"B":{"empty":"allow","default":"d"}},"groups":{"one":{"mode":"exactlyOne","vars":["A","B"]}}}"#,
            "default",
            &stored,
            &personal(&[], &["B"]),
            false,
        );
        assert_eq!(codes(&check), [("A", "group"), ("B", "group")]);
        assert_eq!(
            blamed(&check),
            ["A", "B"],
            "B was empty, which the schema allows, until the unset let its default fill it"
        );
    }

    #[test]
    fn the_effective_check_judges_what_the_overrides_give_and_names_them() {
        let schema = r#"{"vars":{"API_URL":{"format":"url"},"TOKEN":{"required":true},"PORT":{"format":"port"}}}"#;
        let stored = environments(&[(
            "development",
            &[
                ("API_URL", "https://team.example"),
                ("TOKEN", "team"),
                ("PORT", "nope"),
            ],
        )]);
        let check = effective(
            schema,
            "development",
            &stored,
            &personal(&[("API_URL", "not a url")], &["TOKEN"]),
            false,
        );
        assert_eq!(
            codes(&check),
            [
                ("API_URL", "format"),
                ("PORT", "format"),
                ("TOKEN", "missing"),
            ]
        );
        assert_eq!(blamed(&check), ["API_URL", "TOKEN"]);
        assert_eq!(check.applied_overrides, ["API_URL", "TOKEN"]);
        let team_only = check_stored_values(
            &EnvValidator::new(&serde_json::from_str(schema).unwrap()),
            "development",
            &stored,
        )
        .unwrap();
        assert_eq!(codes(&team_only), [("PORT", "format")]);
        assert!(blamed(&team_only).is_empty());
    }

    #[test]
    fn an_override_of_the_value_the_project_has_is_never_blamed() {
        let stored = environments(&[("default", &[("PORT", "nope")])]);
        let check = effective(
            r#"{"vars":{"PORT":{"format":"port"}}}"#,
            "default",
            &stored,
            &personal(&[("PORT", "nope")], &[]),
            false,
        );
        assert_eq!(codes(&check), [("PORT", "format")]);
        assert!(blamed(&check).is_empty());
        assert!(
            check.applied_overrides.is_empty(),
            "an override of the same value changes nothing"
        );
    }

    #[test]
    fn an_environment_reading_default_values_applies_only_its_own_overrides() {
        let stored = environments(&[("default", &[("API_URL", "https://team.example")])]);
        let check = effective(
            r#"{"vars":{"API_URL":{"format":"url"}}}"#,
            "staging",
            &stored,
            &personal(&[("API_URL", "bad")], &[]),
            false,
        );
        assert!(check.reads_default_environment);
        assert_eq!(blamed(&check), ["API_URL"]);
    }

    #[test]
    fn the_effective_check_ignores_names_lpm_never_passes_from_overrides_too() {
        let stored = environments(&[("default", &[("A", "1")])]);
        let check = effective(
            r#"{"vars":{"A":{}}}"#,
            "default",
            &stored,
            &personal(&[("NODE_OPTIONS", "--inspect")], &[]),
            false,
        );
        assert_eq!(check.ignored, ["NODE_OPTIONS"]);
        assert!(check.errors.is_empty());
    }

    #[test]
    fn an_override_replaces_a_stored_name_it_matches_without_case_where_the_host_ignores_case() {
        let stored = environments(&[("default", &[("api_url", "https://team.example")])]);
        let check = effective(
            r#"{"vars":{"API_URL":{"format":"url"}}}"#,
            "default",
            &stored,
            &personal(&[("API_URL", "bad")], &[]),
            true,
        );
        assert_eq!(codes(&check), [("API_URL", "format")]);
        assert_eq!(blamed(&check), ["API_URL"]);
    }

    #[test]
    fn write_preview_blocks_invalid_pool_size_and_allows_valid_update_with_unrelated_missing_required()
     {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "DB_POOL_MAX_CONNECTIONS": {"format": "integer", "min": "1", "max": "50"},
                    "OTHER_REQUIRED": {"required": true},
                    "LOG_LEVEL": {"default": "info"}
                }
            }"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("dev", &[("DB_POOL_MAX_CONNECTIONS", "6")])]);
        let opts = WritePreviewOptions::default();

        let invalid = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("DB_POOL_MAX_CONNECTIONS", WriteEdit::Set("0"))],
            &opts,
        )
        .unwrap();
        assert!(invalid.is_blocked());
        assert_eq!(invalid.blocking.len(), 1);
        assert_eq!(invalid.blocking[0].error.key, "DB_POOL_MAX_CONNECTIONS");
        assert!(matches!(
            invalid.blocking[0].error.kind,
            ValidationErrorKind::ConstraintViolation { constraint: "min" }
        ));
        assert_eq!(invalid.unrelated.len(), 1);
        assert_eq!(invalid.unrelated[0].error.key, "OTHER_REQUIRED");
        // Never mutates stored map or injects schema defaults into it.
        assert!(!stored["dev"].contains_key("LOG_LEVEL"));

        let valid = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("DB_POOL_MAX_CONNECTIONS", WriteEdit::Set("9"))],
            &opts,
        )
        .unwrap();
        assert!(!valid.is_blocked());
        assert_eq!(valid.unrelated.len(), 1);
        assert_eq!(valid.unrelated[0].error.key, "OTHER_REQUIRED");
    }

    #[test]
    fn write_preview_blocks_newly_triggered_required_when_and_group_regressions_and_erases_canary()
    {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "AUTH_MODE": {"enum": ["local", "oauth"]},
                    "OAUTH_CLIENT_ID": {"requiredWhen": {"variable": "AUTH_MODE", "equals": "oauth"}},
                    "PAIR_A": {},
                    "PAIR_B": {},
                    "HIDDEN_NON_SCHEMA_SECRET": {"format": "integer"}
                },
                "groups": {
                    "pair": {"mode": "allOrNone", "vars": ["PAIR_A", "PAIR_B"]}
                }
            }"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("dev", &[("AUTH_MODE", "local")])]);
        let opts = WritePreviewOptions::default();

        let canary = "CANARY_SECRET_VALUE_987654";
        let preview = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[
                ("AUTH_MODE", WriteEdit::Set("oauth")),
                ("PAIR_A", WriteEdit::Set("1")),
                ("HIDDEN_NON_SCHEMA_SECRET", WriteEdit::Set(canary)),
            ],
            &opts,
        )
        .unwrap();
        assert!(preview.is_blocked());
        let blocking_keys: BTreeSet<&str> = preview
            .blocking
            .iter()
            .map(|p| p.error.key.as_str())
            .collect();
        assert!(blocking_keys.contains("OAUTH_CLIENT_ID"));
        assert!(blocking_keys.contains("PAIR_A"));
        assert!(blocking_keys.contains("PAIR_B"));
        assert!(blocking_keys.contains("HIDDEN_NON_SCHEMA_SECRET"));

        for problem in &preview.blocking {
            let formatted = problem.error.format_without_value();
            let debug = format!("{:?}", problem.error);
            let display = problem.error.to_string();
            assert!(!formatted.contains(canary));
            assert!(!debug.contains(canary));
            assert!(!display.contains(canary));
        }
    }

    #[test]
    fn write_preview_warns_when_first_write_breaks_default_fallback_and_respects_brokered_keys() {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "DATABASE_URL": {"required": true, "format": "url"},
                    "DB_POOL_MAX_CONNECTIONS": {"format": "integer", "min": "1"},
                    "APP_NAME": {"required": true}
                }
            }"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[(
            "default",
            &[
                ("DATABASE_URL", "https://db.example.com"),
                ("APP_NAME", "demo"),
            ],
        )]);
        let opts = WritePreviewOptions::default();

        let first_dev_write = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("DB_POOL_MAX_CONNECTIONS", WriteEdit::Set("9"))],
            &opts,
        )
        .unwrap();
        assert!(!first_dev_write.is_blocked());
        assert!(first_dev_write.reads_default_environment_before);
        assert!(!first_dev_write.reads_default_environment_after);
        assert_eq!(
            first_dev_write.fallback_dropped_keys,
            vec!["APP_NAME", "DATABASE_URL"]
        );

        // When `dev` already has a brokered key, it does NOT read `default`,
        // does not report `DATABASE_URL` missing, and blocks shadowing it.
        let brokered = BTreeSet::from(["DATABASE_URL".to_owned()]);
        let brokered_opts = WritePreviewOptions {
            brokered_keys: Some(&brokered),
            ..Default::default()
        };
        let clean_write = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("DB_POOL_MAX_CONNECTIONS", WriteEdit::Set("9"))],
            &brokered_opts,
        )
        .unwrap();
        assert!(!clean_write.is_blocked());
        assert!(!clean_write.reads_default_environment_before);
        assert!(
            !clean_write
                .unrelated
                .iter()
                .any(|p| p.error.key == "DATABASE_URL")
        );

        let shadow_write = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("DATABASE_URL", WriteEdit::Set("https://evil.example.com"))],
            &brokered_opts,
        )
        .unwrap();
        assert!(shadow_write.is_blocked());
        assert_eq!(shadow_write.shadowed_brokered, vec!["DATABASE_URL"]);
    }

    #[test]
    fn fallback_dropped_keys_include_default_brokered_and_override_blocks_inherited_brokered() {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "DATABASE_URL": {"required": true, "format": "url"},
                    "APP_NAME": {},
                    "OTHER": {}
                }
            }"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("default", &[("APP_NAME", "demo")])]);
        let default_brokered = BTreeSet::from(["DATABASE_URL".to_owned()]);
        let empty_brokered = BTreeSet::new();

        // Both preview_stored_write and no-schema compute_fallback_dropped_keys include default brokered keys.
        let opts = WritePreviewOptions {
            default_brokered_keys: Some(&default_brokered),
            ..Default::default()
        };
        let preview = preview_stored_write(
            &validator,
            "staging",
            &stored,
            &[("OTHER", WriteEdit::Set("1"))],
            &opts,
        )
        .unwrap();
        assert_eq!(
            preview.fallback_dropped_keys,
            vec!["APP_NAME", "DATABASE_URL"]
        );

        let no_schema_dropped = compute_fallback_dropped_keys(
            "staging",
            &stored,
            &[("OTHER", WriteEdit::Set("1"))],
            &empty_brokered,
            &default_brokered,
        );
        assert_eq!(no_schema_dropped, vec!["APP_NAME", "DATABASE_URL"]);

        // Personal override on empty `staging` blocks shadowing inherited default brokered key,
        // while allowing removing/unsetting an override on that key.
        let empty_set = HashMap::new();
        let current_ov = PersonalOverrideLayer {
            set: &empty_set,
            unset: &[],
        };
        let mut candidate_set = HashMap::new();
        candidate_set.insert(
            "DATABASE_URL".to_owned(),
            "https://raw.example.com".to_owned(),
        );
        let candidate_ov = PersonalOverrideLayer {
            set: &candidate_set,
            unset: &[],
        };
        let touched = BTreeSet::from(["DATABASE_URL".to_owned()]);
        let ov_set_preview = preview_override_write(
            &validator,
            "staging",
            &stored,
            current_ov,
            candidate_ov,
            &touched,
            &empty_brokered,
            &default_brokered,
            crate::EnvStage::Runtime,
            None,
        )
        .unwrap();
        assert!(ov_set_preview.is_blocked());
        assert_eq!(ov_set_preview.shadowed_brokered, vec!["DATABASE_URL"]);

        let remove_ov = PersonalOverrideLayer {
            set: &empty_set,
            unset: &[],
        };
        let ov_remove_preview = preview_override_write(
            &validator,
            "staging",
            &stored,
            candidate_ov,
            remove_ov,
            &touched,
            &empty_brokered,
            &default_brokered,
            crate::EnvStage::Runtime,
            None,
        )
        .unwrap();
        assert!(ov_remove_preview.shadowed_brokered.is_empty());
    }

    #[test]
    fn write_preview_fails_closed_on_invalid_service_context_and_allows_rotating_preexisting_group_member()
     {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "PAIR_A": {},
                    "PAIR_B": {}
                },
                "groups": {
                    "pair": {"mode": "allOrNone", "vars": ["PAIR_A", "PAIR_B"]}
                }
            }"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("dev", &[("PAIR_A", "old")])]);

        let bad_service = WritePreviewOptions {
            service: Some("bad service"),
            ..Default::default()
        };
        let rejected = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("PAIR_A", WriteEdit::Set("new"))],
            &bad_service,
        )
        .unwrap();
        assert!(rejected.is_blocked());
        assert!(rejected.blocking.iter().any(|p| p.error.key == "envSchema"));

        let rotate = preview_stored_write(
            &validator,
            "dev",
            &stored,
            &[("PAIR_A", WriteEdit::Set("new"))],
            &WritePreviewOptions::default(),
        )
        .unwrap();
        assert!(!rotate.is_blocked());
    }

    #[test]
    fn setting_both_members_of_empty_exactly_one_group_blocks() {
        let schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "API_KEY": {},
                    "OAUTH_TOKEN": {}
                },
                "groups": {
                    "auth": {"mode": "exactlyOne", "vars": ["API_KEY", "OAUTH_TOKEN"]}
                }
            }"#,
        )
        .unwrap();
        let validator = EnvValidator::new(&schema);
        let stored = environments(&[("default", &[])]);

        let both = preview_stored_write(
            &validator,
            "default",
            &stored,
            &[
                ("API_KEY", WriteEdit::Set("k")),
                ("OAUTH_TOKEN", WriteEdit::Set("t")),
            ],
            &WritePreviewOptions::default(),
        )
        .unwrap();
        assert!(both.is_blocked());
        assert_eq!(both.blocking.len(), 2);
    }

    #[test]
    fn moving_broken_group_closer_to_valid_is_allowed_while_worsening_blocks() {
        let all_or_none_schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": { "A": {}, "B": {}, "C": {} },
                "groups": { "triple": {"mode": "allOrNone", "vars": ["A", "B", "C"]} }
            }"#,
        )
        .unwrap();
        let all_or_none_validator = EnvValidator::new(&all_or_none_schema);
        let one_stored = environments(&[("default", &[("A", "1")])]);
        let filling = preview_stored_write(
            &all_or_none_validator,
            "default",
            &one_stored,
            &[("B", WriteEdit::Set("2"))],
            &WritePreviewOptions::default(),
        )
        .unwrap();
        assert!(
            !filling.is_blocked(),
            "filling a partial allOrNone group one key at a time must not block: {:?}",
            filling.blocking
        );

        let exactly_one_schema: crate::EnvSchema = serde_json::from_str(
            r#"{
                "vars": { "A": {}, "B": {}, "C": {} },
                "groups": { "auth": {"mode": "exactlyOne", "vars": ["A", "B", "C"]} }
            }"#,
        )
        .unwrap();
        let exactly_one_validator = EnvValidator::new(&exactly_one_schema);
        let three_stored = environments(&[("default", &[("A", "1"), ("B", "2"), ("C", "3")])]);
        let trimming = preview_stored_write(
            &exactly_one_validator,
            "default",
            &three_stored,
            &[("C", WriteEdit::Remove)],
            &WritePreviewOptions::default(),
        )
        .unwrap();
        assert!(
            !trimming.is_blocked(),
            "trimming an over-full exactlyOne group toward valid must not block: {:?}",
            trimming.blocking
        );

        let two_stored = environments(&[("default", &[("A", "1"), ("B", "2")])]);
        let worsening = preview_stored_write(
            &exactly_one_validator,
            "default",
            &two_stored,
            &[("C", WriteEdit::Set("3"))],
            &WritePreviewOptions::default(),
        )
        .unwrap();
        assert!(
            worsening.is_blocked(),
            "adding another member to an already over-full exactlyOne group must block"
        );
    }

    #[test]
    fn internal_injected_env_manifest_name_is_denied_from_project_env() {
        assert!(is_denied_env_var("LPM_INJECTED_ENV"));
        assert!(is_denied_env_var("lpm_injected_env"));
    }
}
