//! The `lpm.config.json` a source package ships, and how answers to its
//! questions select what `lpm add` delivers.
//!
//! `lpm add`, `lpm publish` and the quality checks read the file through
//! this crate, so a rule means the same thing to each of them.

mod answers;
mod config;

pub use answers::{
    Answers, Selection, check_answers, initial_answer, resolve_unattended, usable_saved_answers,
};
pub use config::{
    ConfigValue, DependencyMap, Ecosystem, Field, FieldKind, FileRule, Include, PackageType,
    SelectOption, SourceConfig,
};
