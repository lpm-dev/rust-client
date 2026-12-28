use indexmap::IndexMap;
use lpm_common::LpmError;
use serde::Deserialize;
use std::borrow::Cow;

/// A source package's `lpm.config.json`.
///
/// Parse it after checking it against the published schema: the model
/// mirrors that schema, rejects the same unknown keys, and keeps the order
/// the package declares its questions in.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    #[serde(rename = "$schema", default)]
    pub schema: Option<String>,
    #[serde(rename = "type", default)]
    pub package_type: Option<PackageType>,
    #[serde(default)]
    pub ecosystem: Ecosystem,
    #[serde(rename = "importAlias", default)]
    pub import_alias: Option<String>,
    /// `None` when the package declares no `configSchema`: it then takes
    /// any `?key=value` answer unchecked, as packages written before the
    /// schema did.
    #[serde(rename = "configSchema", default)]
    pub fields: Option<IndexMap<String, Field>>,
    #[serde(rename = "defaultConfig", default)]
    pub default_config: IndexMap<String, ConfigValue>,
    #[serde(default)]
    pub files: Option<Vec<FileRule>>,
    #[serde(default)]
    pub dependencies: Option<DependencyMap>,
    #[serde(rename = "devDependencies", default)]
    pub dev_dependencies: Option<DependencyMap>,
}

/// The first LPM CLI release that reads file rules' dependencies, the
/// `devDependencies` map, listed condition values and templates. Earlier
/// ones refuse a config that uses them.
pub const NEW_RULES_MINIMUM_CLI: &str = "0.90.0";

/// The first LPM CLI release that reads file rules' `slot` and select
/// options' `requires`. Earlier ones refuse a config that uses them.
pub const V2_RULES_MINIMUM_CLI: &str = "0.92.0";

/// Field name → answer → dependency specifications.
pub type DependencyMap = IndexMap<String, IndexMap<String, Vec<String>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageType {
    Package,
    Source,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    #[default]
    Js,
    Swift,
}

impl Ecosystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Js => "js",
            Self::Swift => "swift",
        }
    }
}

/// A leaf value: authors may write `true` or `42` where an answer is the
/// string `"true"` or `"42"`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum ConfigValue {
    Text(String),
    Flag(bool),
    Number(serde_json::Number),
}

impl ConfigValue {
    /// The value as an answer spells it.
    pub fn as_answer(&self) -> Cow<'_, str> {
        match self {
            Self::Text(text) => Cow::Borrowed(text),
            Self::Flag(flag) => Cow::Borrowed(if *flag { "true" } else { "false" }),
            Self::Number(number) => Cow::Owned(number.to_string()),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    #[serde(rename = "type", default)]
    pub kind: FieldKind,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub default: Option<ConfigValue>,
    #[serde(default)]
    pub required: bool,
    #[serde(rename = "multiSelect", default)]
    pub multi_select: bool,
    #[serde(default)]
    pub options: Vec<SelectOption>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    #[default]
    String,
    Boolean,
    Select,
}

impl Field {
    /// A select that takes several options, its answer joined by commas.
    pub fn is_multi_select(&self) -> bool {
        self.kind == FieldKind::Select && self.multi_select
    }

    pub fn option_values(&self) -> impl Iterator<Item = &str> {
        self.options.iter().map(SelectOption::value)
    }

    pub fn option(&self, value: &str) -> Option<&SelectOption> {
        self.options.iter().find(|option| option.value() == value)
    }

    pub fn has_option(&self, value: &str) -> bool {
        self.option_values().any(|option| option == value)
    }

    pub fn has_requires(&self) -> bool {
        self.options
            .iter()
            .any(|option| !option.requires().is_empty())
    }

    pub fn declares_requires(&self) -> bool {
        self.options.iter().any(SelectOption::declares_requires)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum SelectOption {
    Plain(String),
    Labeled(LabeledOption),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabeledOption {
    pub value: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub requires: Option<Vec<String>>,
}

impl SelectOption {
    pub fn value(&self) -> &str {
        match self {
            Self::Plain(value) => value,
            Self::Labeled(option) => &option.value,
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Plain(value) => value,
            Self::Labeled(option) => option.label.as_deref().unwrap_or(&option.value),
        }
    }

    pub fn requires(&self) -> &[String] {
        match self {
            Self::Plain(_) => &[],
            Self::Labeled(option) => option.requires.as_deref().unwrap_or(&[]),
        }
    }

    pub fn declares_requires(&self) -> bool {
        matches!(self, Self::Labeled(option) if option.requires.is_some())
    }
}

/// Named destination slot for a [`FileRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileSlot {
    Ui,
    Components,
    Hooks,
    Lib,
    Utils,
    Styles,
    Root,
}

impl FileSlot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ui => "ui",
            Self::Components => "components",
            Self::Hooks => "hooks",
            Self::Lib => "lib",
            Self::Utils => "utils",
            Self::Styles => "styles",
            Self::Root => "root",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub src: String,
    #[serde(default)]
    pub dest: Option<String>,
    #[serde(default)]
    pub slot: Option<FileSlot>,
    #[serde(default)]
    pub include: Include,
    #[serde(default)]
    pub condition: Option<IndexMap<String, ConditionValue>>,
    /// Packages the rule's files need at runtime, added when the rule
    /// delivers at least one file.
    #[serde(default)]
    pub dependencies: Option<Vec<String>>,
    /// Packages the rule's files need only to develop, such as a test
    /// runner for delivered tests.
    #[serde(rename = "devDependencies", default)]
    pub dev_dependencies: Option<Vec<String>>,
    /// Whether `lpm add` fills template tokens in the rule's destinations
    /// and in its files' text.
    #[serde(default)]
    pub template: bool,
}

/// What a condition expects of one field: a value, or a list of values any
/// of which matches.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum ConditionValue {
    One(ConfigValue),
    AnyOf(Vec<ConfigValue>),
}

impl ConditionValue {
    pub fn values(&self) -> &[ConfigValue] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::AnyOf(values) => values,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Include {
    #[default]
    Always,
    When,
    Never,
}

impl SourceConfig {
    /// Reads a document already checked against the published schema.
    pub fn from_validated(document: serde_json::Value) -> Result<Self, LpmError> {
        serde_json::from_value(document).map_err(|error| {
            LpmError::Internal(format!(
                "lpm.config.json passed its schema but not the configuration model: {error}"
            ))
        })
    }

    /// Whether lpm.config.json declares the package's dependencies anywhere,
    /// even as an empty list: `lpm add` then takes none from the package's
    /// own package.json.
    pub fn declares_dependencies(&self) -> bool {
        self.dependencies.is_some()
            || self.dev_dependencies.is_some()
            || self
                .files
                .iter()
                .flatten()
                .any(|rule| rule.dependencies.is_some() || rule.dev_dependencies.is_some())
    }

    /// Whether the config uses a v2 rule (`FileRule.slot` or
    /// `SelectOption.requires`) that LPM CLI before [`V2_RULES_MINIMUM_CLI`]
    /// refuses.
    pub fn uses_v2_rules(&self) -> bool {
        self.files.iter().flatten().any(|rule| rule.slot.is_some())
            || self.fields().any(|(_, field)| field.declares_requires())
    }

    /// Whether the config uses a rule LPM CLI before
    /// [`NEW_RULES_MINIMUM_CLI`] refuses.
    pub fn uses_new_rules(&self) -> bool {
        self.uses_v2_rules()
            || self.dev_dependencies.is_some()
            || self.files.iter().flatten().any(|rule| {
                rule.template
                    || rule.dependencies.is_some()
                    || rule.dev_dependencies.is_some()
                    || rule
                        .condition
                        .iter()
                        .flatten()
                        .any(|(_, expected)| matches!(expected, ConditionValue::AnyOf(_)))
            })
    }

    /// The minimum LPM CLI release that accepts every rule in this config, or
    /// `None` when older releases already read it.
    pub fn minimum_cli_version(&self) -> Option<&'static str> {
        if self.uses_v2_rules() {
            Some(V2_RULES_MINIMUM_CLI)
        } else if self.uses_new_rules() {
            Some(NEW_RULES_MINIMUM_CLI)
        } else {
            None
        }
    }

    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.as_ref()?.get(key)
    }

    /// The declared questions, in the order the package asks them.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &Field)> {
        self.fields
            .iter()
            .flatten()
            .map(|(key, field)| (key.as_str(), field))
    }

    /// The answer a field starts from: `defaultConfig` before the field's
    /// own `default`. An empty default is no default, except for a
    /// multi-select, where it selects nothing.
    pub fn default_answer(&self, key: &str) -> Option<Cow<'_, str>> {
        let field = self.field(key);
        self.default_config
            .get(key)
            .or_else(|| field?.default.as_ref())
            .map(ConfigValue::as_answer)
            .filter(|value| !value.is_empty() || field.is_some_and(Field::is_multi_select))
    }
}

/// The prefix an `importAlias` value claims. Trailing slashes count as one.
/// A value that ends in a character a package name can continue with (an
/// ASCII letter or digit, `@`, `.`, `_` or `-`) gets a trailing `/`, so `@`
/// claims `@/lib/cn` but never the scoped package `@radix-ui/react-slot`. Any
/// other value, such as `#`, `~` or `/`, stays as written, since no package
/// name starts with it and `#lib/cn` is a valid subpath import. An empty value
/// is no alias, as it would claim every specifier.
pub fn import_alias_prefix(alias: &str) -> Option<String> {
    if alias.is_empty() {
        return None;
    }
    let stem = alias.trim_end_matches('/');
    let Some(last) = stem.chars().next_back() else {
        return Some("/".to_owned());
    };
    let had_slash = stem.len() < alias.len();
    if had_slash || continues_a_package_name(last) {
        Some(format!("{stem}/"))
    } else {
        Some(stem.to_owned())
    }
}

/// Whether a package name can continue after `c`, so a prefix ending in it
/// needs a `/` before a path.
fn continues_a_package_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn questions_keep_the_order_the_package_declares_them_in() {
        let config = SourceConfig::from_validated(json!({
            "configSchema": {
                "zebra": {"type": "boolean"},
                "apple": {"type": "string"},
                "mango": {"type": "select", "options": ["a"]}
            }
        }))
        .unwrap();

        let keys: Vec<_> = config.fields().map(|(key, _)| key).collect();

        assert_eq!(keys, ["zebra", "apple", "mango"]);
    }

    #[test]
    fn package_defaults_win_over_field_defaults_and_native_values_become_answers() {
        let config = SourceConfig::from_validated(json!({
            "configSchema": {
                "tests": {"type": "boolean", "default": false},
                "size": {"type": "string", "default": 42},
                "theme": {"type": "select", "options": ["dark"], "default": ""},
                "parts": {"type": "select", "multiSelect": true, "options": ["a"], "default": ""}
            },
            "defaultConfig": {"tests": true}
        }))
        .unwrap();

        assert_eq!(config.default_answer("tests").as_deref(), Some("true"));
        assert_eq!(config.default_answer("size").as_deref(), Some("42"));
        assert_eq!(config.default_answer("theme"), None);
        assert_eq!(config.default_answer("parts").as_deref(), Some(""));
    }

    #[test]
    fn native_and_string_values_spell_the_same_answer() {
        for (value, answer) in [
            (json!(true), "true"),
            (json!("true"), "true"),
            (json!(false), "false"),
            (json!(42), "42"),
            (json!("dialog"), "dialog"),
        ] {
            let value: ConfigValue = serde_json::from_value(value).unwrap();
            assert_eq!(value.as_answer(), answer);
        }
        for not_a_leaf in [json!(null), json!(["a"]), json!({"x": 1})] {
            assert!(serde_json::from_value::<ConfigValue>(not_a_leaf).is_err());
        }
    }

    #[test]
    fn labeled_and_plain_options_expose_value_and_label() {
        let config = SourceConfig::from_validated(json!({
            "configSchema": {
                "theme": {"type": "select", "options": ["dark", {"value": "light", "label": "Light mode"}, {"value": "auto"}]}
            }
        }))
        .unwrap();
        let field = config.field("theme").unwrap();

        let labels: Vec<_> = field.options.iter().map(SelectOption::label).collect();

        assert_eq!(labels, ["dark", "Light mode", "auto"]);
        assert!(field.has_option("light"));
        assert!(!field.has_option("Light mode"));
    }

    #[test]
    fn a_document_outside_the_model_is_an_internal_error() {
        let error = SourceConfig::from_validated(json!({"futureKey": true})).unwrap_err();

        assert_eq!(error.error_code(), "internal");
    }

    #[test]
    fn import_alias_prefix_adds_a_slash_only_after_an_ascii_package_name_character() {
        assert_eq!(import_alias_prefix("@").as_deref(), Some("@/"));
        assert_eq!(
            import_alias_prefix("@/components").as_deref(),
            Some("@/components/")
        );
        assert_eq!(import_alias_prefix("lib.v2").as_deref(), Some("lib.v2/"));
        assert_eq!(import_alias_prefix("ui-").as_deref(), Some("ui-/"));
        assert_eq!(import_alias_prefix("ui_").as_deref(), Some("ui_/"));
        assert_eq!(import_alias_prefix("#").as_deref(), Some("#"));
        assert_eq!(import_alias_prefix("~").as_deref(), Some("~"));
        assert_eq!(import_alias_prefix("café").as_deref(), Some("café"));
    }

    #[test]
    fn import_alias_prefix_collapses_trailing_slashes_to_one() {
        assert_eq!(import_alias_prefix("@/").as_deref(), Some("@/"));
        assert_eq!(import_alias_prefix("@//").as_deref(), Some("@/"));
        assert_eq!(import_alias_prefix("lib//").as_deref(), Some("lib/"));
        assert_eq!(import_alias_prefix("#/").as_deref(), Some("#/"));
        assert_eq!(import_alias_prefix("/").as_deref(), Some("/"));
        assert_eq!(import_alias_prefix("//").as_deref(), Some("/"));
    }

    #[test]
    fn import_alias_prefix_treats_an_empty_value_as_no_alias() {
        assert_eq!(import_alias_prefix(""), None);
    }

    #[test]
    fn file_slot_and_option_requires_deserialize_and_require_v2_minimum_cli() {
        let with_slot = SourceConfig::from_validated(json!({
            "files": [{"src": "button.tsx", "slot": "ui"}]
        }))
        .unwrap();
        assert_eq!(
            with_slot.files.as_ref().unwrap()[0].slot,
            Some(FileSlot::Ui)
        );
        assert!(with_slot.uses_v2_rules());
        assert!(with_slot.uses_new_rules());
        assert_eq!(with_slot.minimum_cli_version(), Some(V2_RULES_MINIMUM_CLI));

        let with_requires = SourceConfig::from_validated(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": [
                        "button",
                        {"value": "dialog", "label": "Dialog", "requires": ["button"]}
                    ]
                }
            }
        }))
        .unwrap();
        let field = with_requires.field("components").unwrap();
        assert!(field.has_requires());
        assert_eq!(field.option("dialog").unwrap().requires(), ["button"]);
        assert!(field.option("button").unwrap().requires().is_empty());
        assert_eq!(
            with_requires.minimum_cli_version(),
            Some(V2_RULES_MINIMUM_CLI)
        );
    }
}
