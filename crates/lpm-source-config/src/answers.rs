use crate::config::{
    ConditionValue, DependencyMap, Field, FieldKind, FileRule, Include, SourceConfig,
};
use indexmap::IndexMap;
use lpm_common::LpmError;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// Answers by field, spelled as in `?field=value`: a boolean is `true` or
/// `false`, a multi-select's options are joined by commas, and an empty
/// value is an explicit "none".
pub type Answers = BTreeMap<String, String>;

/// Checks answers against the questions the package declares and puts them
/// in their canonical form. An empty answer means "none": it stays empty
/// for a select or a string, and turns a boolean off. Errors quote neither
/// the key nor the value, either of which can hold a secret.
pub fn check_answers(config: &SourceConfig, answers: &mut Answers) -> Result<(), LpmError> {
    let Some(fields) = config.fields.as_ref() else {
        return Ok(());
    };
    if answers.keys().any(|key| !fields.contains_key(key)) {
        let declared = fields.keys().map(String::as_str).collect::<Vec<_>>();
        return Err(LpmError::SourcePackage(if declared.is_empty() {
            "inline configuration names a key this package doesn't declare; it declares none"
                .to_string()
        } else {
            format!(
                "inline configuration names a key this package doesn't declare; it declares: {}",
                declared.join(", ")
            )
        }));
    }
    for (key, value) in answers.iter_mut() {
        *value = canonical_answer(key, &fields[key], value)?;
    }
    Ok(())
}

pub(crate) fn canonical_answer(key: &str, field: &Field, value: &str) -> Result<String, LpmError> {
    if value.is_empty() {
        if field.kind == FieldKind::Boolean {
            return Ok("false".to_string());
        }
        if field.required {
            return Err(LpmError::SourcePackage(format!(
                "required configuration '{key}' cannot be empty"
            )));
        }
        return Ok(String::new());
    }
    match field.kind {
        FieldKind::Boolean if value != "true" && value != "false" => Err(LpmError::SourcePackage(
            format!("configuration '{key}' must be 'true' or 'false'"),
        )),
        FieldKind::Select => {
            let selections = value.split(',').map(str::trim).collect::<Vec<_>>();
            if !field.multi_select && selections.len() != 1 {
                return Err(LpmError::SourcePackage(format!(
                    "configuration '{key}' accepts one selection"
                )));
            }
            if selections
                .iter()
                .any(|selection| selection.is_empty() || !field.has_option(selection))
            {
                return Err(LpmError::SourcePackage(format!(
                    "configuration '{key}' accepts only: {}",
                    field.option_values().collect::<Vec<_>>().join(", ")
                )));
            }
            Ok(selections.join(","))
        }
        _ => Ok(value.to_string()),
    }
}

/// Checks that every answer to a question a template fills is a name a
/// token takes (see [`crate::is_template_value`]). An empty answer passes:
/// whether a delivery needs one depends on the rules it selects. Errors
/// don't quote the answer.
pub fn check_template_answers(
    template_fields: &BTreeSet<&str>,
    answers: &Answers,
) -> Result<(), LpmError> {
    for key in template_fields {
        if answers
            .get(*key)
            .is_some_and(|value| !value.is_empty() && !crate::is_template_value(value))
        {
            return Err(LpmError::SourcePackage(template_answer_rule(key)));
        }
    }
    Ok(())
}

/// What an answer that fills a template must look like.
pub fn template_answer_rule(key: &str) -> String {
    format!(
        "configuration '{key}' names files and code lpm add writes, so it takes a letter \
         followed by up to {} letters, digits, '_' or '-'",
        crate::MAX_TEMPLATE_VALUE - 1
    )
}

/// The saved answers this version of the package still accepts, and the
/// fields whose saved answer it no longer does. A field the package dropped
/// is left out of both, and so is every answer of a package without a
/// `configSchema`, which `lpm add` never saves.
pub fn usable_saved_answers(
    config: &SourceConfig,
    saved: &Answers,
    template_fields: &BTreeSet<&str>,
) -> (Answers, Vec<String>) {
    let Some(fields) = config.fields.as_ref() else {
        return (Answers::new(), Vec::new());
    };
    let mut usable = Answers::new();
    let mut rejected = Vec::new();
    for (key, value) in saved {
        let Some(field) = fields.get(key) else {
            continue;
        };
        match canonical_answer(key, field, value) {
            Ok(value)
                if value.is_empty()
                    || !template_fields.contains(key.as_str())
                    || crate::is_template_value(&value) =>
            {
                usable.insert(key.clone(), value);
            }
            _ => rejected.push(key.clone()),
        }
    }
    (usable, rejected)
}

/// The answer a prompt starts from: the saved one, else the package
/// default.
pub fn initial_answer(config: &SourceConfig, key: &str, saved: &Answers) -> Option<String> {
    saved
        .get(key)
        .cloned()
        .or_else(|| config.default_answer(key).map(|value| value.into_owned()))
}

/// Answers every question nobody answered, without prompting: from the
/// saved answers, else the package defaults, else, for a required field, a
/// boolean's `false` or a select's only option. A multi-select stays
/// unanswered, which takes every option, and so does an optional field;
/// any other required field is an error.
pub fn resolve_unattended(
    config: &SourceConfig,
    answers: &mut Answers,
    saved: &Answers,
) -> Result<(), LpmError> {
    for (key, field) in config.fields() {
        if answers.contains_key(key) {
            continue;
        }
        if let Some(value) = saved.get(key) {
            answers.insert(key.to_string(), value.clone());
            continue;
        }
        let fallback = || match field.kind {
            FieldKind::Boolean if field.required => Some("false".to_string()),
            FieldKind::Select if field.required && field.options.len() == 1 => {
                Some(field.options[0].value().to_string())
            }
            _ => None,
        };
        let Some(value) = config
            .default_answer(key)
            .map(|value| value.into_owned())
            .or_else(fallback)
        else {
            if field.required && !field.is_multi_select() {
                return Err(LpmError::SourcePackage(format!(
                    "required configuration '{key}' has no default; provide it in the package spec as '?{key}=value'"
                )));
            }
            continue;
        };
        answers.insert(key.to_string(), canonical_answer(key, field, &value)?);
    }
    Ok(())
}

/// Whether a package needs a dependency to run or only to develop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyKind {
    Runtime,
    Development,
}

impl DependencyKind {
    /// The package.json section `lpm add` writes a new entry to.
    pub fn section(self) -> &'static str {
        match self {
            Self::Runtime => "dependencies",
            Self::Development => "devDependencies",
        }
    }
}

/// A dependency lpm.config.json declares, as its specification reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclaredDependency<'a> {
    pub spec: &'a str,
    pub kind: DependencyKind,
}

/// What a set of answers selects. A question nobody answered still has a
/// meaning: a multi-select takes every option, a boolean is `false`, and a
/// single select or a string matches nothing.
pub struct Selection<'a> {
    config: &'a SourceConfig,
    answers: &'a Answers,
}

impl<'a> Selection<'a> {
    pub fn new(config: &'a SourceConfig, answers: &'a Answers) -> Self {
        Self { config, answers }
    }

    /// `text` with its template tokens filled from the answers.
    pub fn fill<'t>(&self, text: &'t str) -> Cow<'t, str> {
        self.config.fill_template(text, self.answers)
    }

    /// Whether `lpm add` copies what a file rule names.
    pub fn includes(&self, rule: &FileRule) -> bool {
        match rule.include {
            Include::Never => false,
            Include::Always => true,
            Include::When => rule
                .condition
                .as_ref()
                .is_none_or(|condition| self.matches(condition)),
        }
    }

    /// Whether every key of a condition matches one of the values it
    /// lists. A key the package doesn't declare can never be answered, so
    /// it doesn't narrow the condition.
    pub fn matches(&self, condition: &IndexMap<String, ConditionValue>) -> bool {
        condition.iter().all(|(key, expected)| {
            expected
                .values()
                .iter()
                .any(|value| self.answer_is(key, &value.as_answer()))
        })
    }

    fn answer_is(&self, key: &str, expected: &str) -> bool {
        let answer = self.answers.get(key).map(String::as_str);
        let Some(field) = self.config.field(key) else {
            return answer.is_none_or(|answer| {
                answer
                    .split(',')
                    .map(str::trim)
                    .any(|value| value == expected)
            });
        };
        match field.kind {
            FieldKind::Boolean => answer.unwrap_or("false") == expected,
            FieldKind::Select if field.multi_select => match answer {
                None => field.has_option(expected),
                Some(answer) => {
                    !answer.is_empty() && answer.split(',').any(|value| value == expected)
                }
            },
            FieldKind::Select => {
                answer.is_some_and(|answer| !answer.is_empty() && answer == expected)
            }
            FieldKind::String => answer == Some(expected),
        }
    }

    /// The values a field's answer stands for, as `dependencies` keys:
    /// every option of an unanswered multi-select, `false` for an
    /// unanswered boolean, nothing for any other unanswered field.
    pub fn values(&self, key: &str) -> Vec<&'a str> {
        let answer = self.answers.get(key).map(String::as_str);
        let Some(field) = self.config.field(key) else {
            return answer
                .map(|answer| answer.split(',').map(str::trim).collect())
                .unwrap_or_default();
        };
        match (field.kind, answer) {
            (FieldKind::Boolean, None) => vec!["false"],
            (FieldKind::Select, None) if field.multi_select => field.option_values().collect(),
            (_, None) => Vec::new(),
            (FieldKind::Select, Some(answer)) if field.multi_select => answer
                .split(',')
                .filter(|value| !value.is_empty())
                .collect(),
            (FieldKind::Select, Some("")) => Vec::new(),
            (_, Some(answer)) => vec![answer],
        }
    }

    /// The dependencies a delivery needs, in the order lpm.config.json
    /// declares them: those its `dependencies` and `devDependencies` maps
    /// select, then those of each rule that `delivers` says copies files.
    pub fn dependencies(&self, delivers: impl Fn(usize) -> bool) -> Vec<DeclaredDependency<'a>> {
        let config = self.config;
        let mut declared = Vec::new();
        for (map, kind) in [
            (config.dependencies.as_ref(), DependencyKind::Runtime),
            (
                config.dev_dependencies.as_ref(),
                DependencyKind::Development,
            ),
        ] {
            if let Some(map) = map {
                declared.extend(
                    self.map_dependencies(map)
                        .map(|spec| DeclaredDependency { spec, kind }),
                );
            }
        }
        for (index, rule) in config.files.iter().flatten().enumerate() {
            if !delivers(index) {
                continue;
            }
            for (specs, kind) in [
                (rule.dependencies.as_deref(), DependencyKind::Runtime),
                (
                    rule.dev_dependencies.as_deref(),
                    DependencyKind::Development,
                ),
            ] {
                declared.extend(
                    specs
                        .into_iter()
                        .flatten()
                        .map(|spec| DeclaredDependency { spec, kind }),
                );
            }
        }
        declared
    }

    /// The specifications a `dependencies` map selects, in the order the
    /// map lists fields and a field lists its values. A key no question
    /// declares and no answer gives selects every branch, as a condition on
    /// it matches every file.
    pub fn map_dependencies(&self, map: &'a DependencyMap) -> impl Iterator<Item = &'a str> + '_ {
        map.iter().flat_map(move |(key, branches)| {
            let selected: Vec<&str> =
                if self.config.field(key).is_none() && !self.answers.contains_key(key) {
                    branches.keys().map(String::as_str).collect()
                } else {
                    self.values(key)
                };
            selected
                .into_iter()
                .filter_map(|value| branches.get(value))
                .flatten()
                .map(String::as_str)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(document: serde_json::Value) -> SourceConfig {
        SourceConfig::from_validated(document).unwrap()
    }

    fn answers(pairs: &[(&str, &str)]) -> Answers {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn sample() -> SourceConfig {
        config(json!({
            "configSchema": {
                "parts": {"type": "select", "multiSelect": true, "options": ["cn", "slug"]},
                "dates": {"type": "select", "options": ["intl", "dayjs"]},
                "tests": {"type": "boolean"},
                "name": {"type": "string"}
            }
        }))
    }

    fn condition(document: serde_json::Value) -> IndexMap<String, ConditionValue> {
        serde_json::from_value(document).unwrap()
    }

    #[test]
    fn checking_rejects_undeclared_keys_and_values_a_field_cannot_take_without_echoing_them() {
        let config = sample();
        for (key, value, says) in [
            ("tests", "maybe", "'tests' must be 'true' or 'false'"),
            ("dates", "intl,dayjs", "'dates' accepts one selection"),
            ("parts", "cn,secret", "'parts' accepts only: cn, slug"),
            ("secret", "x", "it declares: parts, dates, tests, name"),
        ] {
            let error = check_answers(&config, &mut answers(&[(key, value)]))
                .unwrap_err()
                .to_string();
            assert!(error.contains(says), "{error}");
            assert!(!error.contains("secret") || key != "secret", "{error}");
        }
    }

    #[test]
    fn an_empty_answer_means_none_and_turns_a_boolean_off() {
        let config = sample();
        let mut given = answers(&[("parts", ""), ("dates", ""), ("tests", ""), ("name", "")]);

        check_answers(&config, &mut given).unwrap();

        assert_eq!(
            given,
            answers(&[
                ("parts", ""),
                ("dates", ""),
                ("tests", "false"),
                ("name", "")
            ])
        );
    }

    #[test]
    fn a_required_field_rejects_an_empty_answer_except_a_boolean_which_turns_off() {
        let config = config(json!({"configSchema": {
            "name": {"type": "string", "required": true},
            "flag": {"type": "boolean", "required": true}
        }}));

        let error = check_answers(&config, &mut answers(&[("name", "")])).unwrap_err();
        let mut flag = answers(&[("flag", "")]);
        check_answers(&config, &mut flag).unwrap();

        assert!(error.to_string().contains("'name' cannot be empty"));
        assert_eq!(flag, answers(&[("flag", "false")]));
    }

    #[test]
    fn multi_select_answers_are_trimmed_and_joined() {
        let config = sample();
        let mut given = answers(&[("parts", " cn , slug")]);

        check_answers(&config, &mut given).unwrap();

        assert_eq!(given["parts"], "cn,slug");
    }

    #[test]
    fn a_package_without_a_config_schema_takes_any_answer() {
        let config = config(json!({"files": []}));
        let mut given = answers(&[("theme", "dark")]);

        check_answers(&config, &mut given).unwrap();

        assert_eq!(given, answers(&[("theme", "dark")]));
    }

    #[test]
    fn unattended_answers_come_from_saved_then_defaults_then_required_fallbacks() {
        let config = config(json!({
            "configSchema": {
                "saved": {"type": "select", "options": ["a", "b"], "default": "a"},
                "defaulted": {"type": "select", "options": ["a", "b"], "default": "b"},
                "flag": {"type": "boolean", "required": true},
                "only": {"type": "select", "options": ["x"], "required": true},
                "optional": {"type": "string"}
            }
        }));
        let mut resolved = Answers::new();

        resolve_unattended(&config, &mut resolved, &answers(&[("saved", "b")])).unwrap();

        assert_eq!(
            resolved,
            answers(&[
                ("saved", "b"),
                ("defaulted", "b"),
                ("flag", "false"),
                ("only", "x")
            ])
        );
    }

    #[test]
    fn an_unattended_required_field_without_any_answer_is_an_error() {
        let config =
            config(json!({"configSchema": {"name": {"type": "string", "required": true}}}));

        let error = resolve_unattended(&config, &mut Answers::new(), &Answers::new()).unwrap_err();

        assert!(error.to_string().contains("'?name=value'"), "{error}");
    }

    #[test]
    fn an_unattended_required_checklist_takes_every_option_as_the_prompt_starts() {
        let config = config(json!({"configSchema": {
            "parts": {"type": "select", "multiSelect": true, "options": ["a", "b"], "required": true}
        }}));
        let mut resolved = Answers::new();

        resolve_unattended(&config, &mut resolved, &Answers::new()).unwrap();

        assert!(resolved.is_empty());
        let selection = Selection::new(&config, &resolved);
        assert_eq!(selection.values("parts"), ["a", "b"]);
    }

    #[test]
    fn an_invalid_package_default_is_an_error() {
        let config = config(
            json!({"configSchema": {"theme": {"type": "select", "options": ["a"], "default": "b"}}}),
        );

        let error = resolve_unattended(&config, &mut Answers::new(), &Answers::new()).unwrap_err();

        assert!(
            error.to_string().contains("'theme' accepts only: a"),
            "{error}"
        );
    }

    #[test]
    fn saved_answers_a_new_version_rejects_are_reported_and_dropped_fields_are_forgotten() {
        let config = sample();
        let saved = answers(&[("dates", "moment"), ("parts", "cn"), ("removed", "x")]);

        let (usable, rejected) = usable_saved_answers(&config, &saved, &BTreeSet::new());

        assert_eq!(usable, answers(&[("parts", "cn")]));
        assert_eq!(rejected, ["dates"]);
    }

    #[test]
    fn a_saved_answer_that_cannot_fill_its_template_is_rejected() {
        let config = sample();
        let saved = answers(&[("name", "../escape")]);

        let (usable, rejected) = usable_saved_answers(&config, &saved, &BTreeSet::from(["name"]));

        assert!(usable.is_empty());
        assert_eq!(rejected, ["name"]);
    }

    #[test]
    fn template_answers_must_be_names_without_echoing_them() {
        let fields = BTreeSet::from(["name"]);

        assert!(check_template_answers(&fields, &answers(&[("name", "invoice-item")])).is_ok());
        assert!(check_template_answers(&fields, &answers(&[("name", "")])).is_ok());
        let error = check_template_answers(&fields, &answers(&[("name", "x\";alert(1)//")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("'name' names files and code"), "{error}");
        assert!(!error.contains("alert"), "{error}");
    }

    #[test]
    fn a_prompt_starts_from_the_saved_answer_before_the_default() {
        let config = config(
            json!({"configSchema": {"theme": {"type": "select", "options": ["a", "b"], "default": "a"}}}),
        );

        assert_eq!(
            initial_answer(&config, "theme", &answers(&[("theme", "b")])).as_deref(),
            Some("b")
        );
        assert_eq!(
            initial_answer(&config, "theme", &Answers::new()).as_deref(),
            Some("a")
        );
    }

    #[test]
    fn an_unanswered_multi_select_takes_every_option() {
        let config = sample();
        let none = Answers::new();
        let selection = Selection::new(&config, &none);

        assert!(selection.matches(&condition(json!({"parts": "cn"}))));
        assert!(selection.matches(&condition(json!({"parts": "slug"}))));
        assert!(!selection.matches(&condition(json!({"parts": "other"}))));
    }

    #[test]
    fn an_explicitly_empty_multi_select_takes_no_option() {
        let config = sample();
        let given = answers(&[("parts", "")]);
        let selection = Selection::new(&config, &given);

        assert!(!selection.matches(&condition(json!({"parts": "cn"}))));
        assert!(!selection.matches(&condition(json!({"parts": ""}))));
        assert!(selection.values("parts").is_empty());
    }

    #[test]
    fn an_unanswered_boolean_is_false() {
        let config = sample();
        let none = Answers::new();
        let selection = Selection::new(&config, &none);

        assert!(!selection.matches(&condition(json!({"tests": true}))));
        assert!(selection.matches(&condition(json!({"tests": false}))));
        assert!(selection.matches(&condition(json!({"tests": "false"}))));
    }

    #[test]
    fn an_unanswered_single_select_or_string_matches_nothing() {
        let config = sample();
        let none = Answers::new();
        let selection = Selection::new(&config, &none);

        assert!(!selection.matches(&condition(json!({"dates": "intl"}))));
        assert!(!selection.matches(&condition(json!({"name": "x"}))));
        assert!(!selection.matches(&condition(json!({"name": ""}))));
    }

    #[test]
    fn a_single_select_answered_none_matches_nothing() {
        let config = sample();
        let given = answers(&[("dates", "")]);
        let selection = Selection::new(&config, &given);

        assert!(!selection.matches(&condition(json!({"dates": ""}))));
        assert!(selection.values("dates").is_empty());
    }

    #[test]
    fn a_string_matches_its_exact_answer_only() {
        let config = sample();
        let given = answers(&[("name", "a,b")]);
        let selection = Selection::new(&config, &given);

        assert!(selection.matches(&condition(json!({"name": "a,b"}))));
        assert!(!selection.matches(&condition(json!({"name": "a"}))));
    }

    #[test]
    fn a_condition_on_an_undeclared_key_does_not_narrow_it() {
        let config = sample();
        let none = Answers::new();
        let selection = Selection::new(&config, &none);

        assert!(selection.matches(&condition(json!({"typo": "x", "tests": false}))));
        assert!(!selection.matches(&condition(json!({"typo": "x", "tests": true}))));
    }

    #[test]
    fn a_package_without_a_config_schema_matches_answers_by_comma_separated_value() {
        let config = config(json!({}));
        let given = answers(&[("theme", "dark, dim")]);
        let selection = Selection::new(&config, &given);

        assert!(selection.matches(&condition(json!({"theme": "dim"}))));
        assert!(!selection.matches(&condition(json!({"theme": "light"}))));
        assert!(selection.matches(&condition(json!({"unanswered": "x"}))));
        assert_eq!(selection.values("theme"), ["dark", "dim"]);
    }

    #[test]
    fn an_unanswered_undeclared_key_selects_every_dependency_branch_as_it_matches_every_file() {
        let config = config(json!({}));
        let map: DependencyMap = serde_json::from_value(json!({
            "icons": {"lucide": ["lucide-react"], "hero": ["@heroicons/react"]},
            "theme": {"dark": ["dark-theme"], "light": ["light-theme"]}
        }))
        .unwrap();
        let given = answers(&[("theme", "dark")]);

        let selected: Vec<_> = Selection::new(&config, &given)
            .map_dependencies(&map)
            .collect();

        assert_eq!(selected, ["lucide-react", "@heroicons/react", "dark-theme"]);
    }

    #[test]
    fn a_package_without_a_config_schema_uses_no_saved_answers() {
        let (usable, rejected) = usable_saved_answers(
            &config(json!({})),
            &answers(&[("token", "secret")]),
            &BTreeSet::new(),
        );

        assert!(usable.is_empty());
        assert!(rejected.is_empty());
    }

    #[test]
    fn rules_follow_their_include_mode() {
        let config = sample();
        let given = answers(&[("tests", "true")]);
        let selection = Selection::new(&config, &given);
        let rule =
            |document: serde_json::Value| -> FileRule { serde_json::from_value(document).unwrap() };

        assert!(selection.includes(&rule(json!({"src": "a"}))));
        assert!(!selection.includes(&rule(json!({"src": "a", "include": "never"}))));
        assert!(selection.includes(&rule(
            json!({"src": "a", "include": "when", "condition": {"tests": true}})
        )));
        assert!(!selection.includes(&rule(
            json!({"src": "a", "include": "when", "condition": {"tests": false}})
        )));
        assert!(selection.includes(&rule(json!({"src": "a", "condition": {"tests": false}}))));
    }

    #[test]
    fn a_listed_condition_value_matches_any_of_its_values() {
        let config = sample();
        let given = answers(&[("dates", "dayjs"), ("parts", "slug")]);
        let selection = Selection::new(&config, &given);

        assert!(selection.matches(&condition(json!({"dates": ["intl", "dayjs"]}))));
        assert!(selection.matches(&condition(
            json!({"parts": ["cn", "slug"], "dates": "dayjs"})
        )));
        assert!(!selection.matches(&condition(json!({"dates": ["intl"]}))));
        assert!(!selection.matches(&condition(json!({"dates": []}))));
    }

    #[test]
    fn declared_dependencies_come_from_both_maps_then_from_each_delivering_rule() {
        let config = config(json!({
            "configSchema": {"tests": {"type": "boolean"}},
            "files": [
                {"src": "a.ts", "dependencies": ["a-runtime@1"], "devDependencies": ["a-dev@1"]},
                {"src": "b.ts", "dependencies": ["b-runtime@1"]},
                {"src": "c.ts", "devDependencies": ["c-dev@1"]}
            ],
            "dependencies": {"tests": {"false": ["map-runtime@1"]}},
            "devDependencies": {"tests": {"false": ["map-dev@1"]}}
        }));
        let none = Answers::new();

        let declared = Selection::new(&config, &none).dependencies(|rule| rule != 1);

        let runtime = DependencyKind::Runtime;
        let development = DependencyKind::Development;
        assert_eq!(
            declared,
            [
                DeclaredDependency {
                    spec: "map-runtime@1",
                    kind: runtime
                },
                DeclaredDependency {
                    spec: "map-dev@1",
                    kind: development
                },
                DeclaredDependency {
                    spec: "a-runtime@1",
                    kind: runtime
                },
                DeclaredDependency {
                    spec: "a-dev@1",
                    kind: development
                },
                DeclaredDependency {
                    spec: "c-dev@1",
                    kind: development
                },
            ]
        );
    }

    #[test]
    fn any_declared_list_even_empty_stops_the_package_json_fallback() {
        for document in [
            json!({"files": [{"src": "a.ts", "devDependencies": []}]}),
            json!({"devDependencies": {}}),
            json!({"dependencies": {}}),
        ] {
            assert!(
                config(document.clone()).declares_dependencies(),
                "{document}"
            );
        }
        assert!(!config(json!({"files": [{"src": "a.ts"}]})).declares_dependencies());
    }

    #[test]
    fn dependency_maps_follow_the_same_meaning_of_unanswered_fields() {
        let config = sample();
        let map: DependencyMap = serde_json::from_value(json!({
            "parts": {"cn": ["clsx@^2"], "slug": ["slugify@^1"]},
            "tests": {"true": ["vitest@^5"], "false": ["no-tests@1"]},
            "dates": {"intl": ["intl@1"]}
        }))
        .unwrap();
        let none = Answers::new();

        let selected: Vec<_> = Selection::new(&config, &none)
            .map_dependencies(&map)
            .collect();

        assert_eq!(selected, ["clsx@^2", "slugify@^1", "no-tests@1"]);
    }
}
