//! The `lpm.config.json` a source package ships, and how answers to its
//! questions select what `lpm add` delivers.
//!
//! `lpm add`, `lpm publish` and the quality checks read the file through
//! this crate, so a rule means the same thing to each of them.

mod answers;
mod check;
mod config;
mod files;
mod schema;
mod template;

pub use answers::{
    Answers, AppliedInlineConfig, ConfigOp, DeclaredDependency, DependencyKind, InlineAnswer,
    InlineConfig, LARGE_MULTI_SELECT_THRESHOLD, Selection, apply_inline_config, check_answers,
    check_template_answers, expand_multi_select_requires, extra_required_options, initial_answer,
    resolve_unattended, resolve_unattended_with_state, template_answer_rule, usable_saved_answers,
};
pub use check::{
    Problem, Severity, TemplateFile, check, default_answers, rule_sources, template_files,
};
pub use config::{
    ConditionValue, ConfigValue, DependencyMap, Ecosystem, Field, FieldKind, FileRule, FileSlot,
    Include, NEW_RULES_MINIMUM_CLI, PackageType, SelectOption, SourceConfig, V2_RULES_MINIMUM_CLI,
    import_alias_prefix,
};
pub use files::{
    destination, fallback_copies, select_sources, starts_with_drive, with_forward_slashes,
};
pub use schema::{SchemaError, schema_text, validate};
pub use template::{
    Case, MAX_TEMPLATE_FILE_BYTES, MAX_TEMPLATE_VALUE, Token, Tokens, is_template_value, tokens,
};
