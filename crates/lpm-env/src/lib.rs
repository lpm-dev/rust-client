//! Environment variable schema validation for LPM.
//!
//! Parses an `envSchema` section from `lpm.json` and validates a set of
//! environment variables against it. Validation is synchronous and pure —
//! no network calls, no file I/O. Takes `(schema, env_map)`, returns
//! `Vec<ValidationError>`.
//!
//! # Schema Format
//!
//! ```json
//! {
//!   "envSchema": {
//!     "vars": {
//!       "DATABASE_URL": { "required": true, "format": "url" },
//!       "PORT": { "default": "3000", "format": "port" },
//!       "STRIPE_SECRET_KEY": { "required": true, "secret": true, "pattern": "^sk_(test|live)_.*$" }
//!     }
//!   }
//! }
//! ```

mod characters;
mod constraints;
pub mod contract;
mod definition;
mod example;
mod inheritance;
mod names;
mod object;
mod personal;
mod print;
pub mod resolver;
mod schema;
mod scopes;
mod stored;
mod unknown_fields;
mod validate;

pub use characters::{
    CharacterKind, CharacterRun, FoundCharacter, HiddenCharacter, MAX_LISTED_CHARACTERS,
    MAX_LISTED_RUNS, ShownCharacters, ValueCharacters, check_value_characters,
    remove_hidden_characters, show_hidden_characters, strip_single_line_end, trim_ends,
};
pub use example::generate as generate_env_example;
pub use inheritance::{EnvDefinition, EnvironmentsConfig, list_environments, resolve_chain};
pub use names::{CasingConflict, EnvName, align_declared_casing};
pub use personal::{PersonalOverrideLayer, PersonalOverrideOrigins, apply_personal_overrides};
pub use print::{
    DotenvQuotes, PrintFormat, describe_invalid_env_var_name, format_env, is_valid_env_var_name,
    try_format_env,
};
pub use resolver::{EnvSource, ResolvedEnv, extract_mode_from_env_path};
pub use schema::{
    CiStorage, EmptyPolicy, EnvSchema, EnvVarRule, EqualityCondition, PresenceCondition,
    RequiredWhen, VarFormat, VarGroup, VarGroupMode,
};
pub use scopes::{EnvStage, EvalContext, ScopeSelector, ScopedDefault};
pub use stored::{
    DEFAULT_ENVIRONMENT, INHERITED_RUNTIME_HOOKS, StoredValuesCheck, WriteEdit, WritePreview,
    WritePreviewOptions, WritePreviewProblem, check_stored_values,
    check_stored_values_with_overrides, compute_fallback_dropped_keys,
    compute_fallback_dropped_keys_env, is_denied_env_var, is_never_passed, preview_override_write,
    preview_override_write_env, preview_stored_write, preview_stored_write_env,
    reads_default_environment,
};
pub use unknown_fields::{
    UnknownField, first_unknown_definition_field, first_unknown_schema_field,
    format_unknown_key_serde_error, nearest_known_config_key, parse_unknown_key_serde_error,
};
pub use validate::{EnvValidator, ValidationError, ValidationErrorKind, validate, validate_schema};

pub use contract::{
    ComposedEnvContract, EnvContractConflict, EnvContractContributor, compose_env_contracts,
};
pub use definition::{EnvSchemaDefinition, env_schema_preset};
