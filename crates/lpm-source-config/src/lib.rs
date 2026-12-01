//! The `lpm.config.json` a source package ships, and how answers to its
//! questions select what `lpm add` delivers.
//!
//! `lpm add`, `lpm publish` and the quality checks read the file through
//! this crate, so a rule means the same thing to each of them.

mod answers;
mod check;
mod config;
mod files;
mod template;

pub use answers::{
    Answers, DeclaredDependency, DependencyKind, Selection, check_answers, check_template_answers,
    initial_answer, resolve_unattended, template_answer_rule, usable_saved_answers,
};
pub use check::{Problem, Severity, TemplateFile, check, default_answers, template_files};
pub use config::{
    ConditionValue, ConfigValue, DependencyMap, Ecosystem, Field, FieldKind, FileRule, Include,
    NEW_RULES_MINIMUM_CLI, PackageType, SelectOption, SourceConfig,
};
pub use files::{destination, select_sources};
pub use template::{
    Case, MAX_TEMPLATE_FILE_BYTES, MAX_TEMPLATE_VALUE, Token, Tokens, is_template_value, tokens,
};
