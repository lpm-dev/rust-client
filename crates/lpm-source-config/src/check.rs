//! What `lpm publish` checks in a source package's lpm.config.json against
//! the files it ships, so an author finds out before a consumer's `lpm add`
//! does.

use crate::answers::{Answers, Selection, canonical_answer};
use crate::config::{ConfigValue, DependencyMap, Field, FieldKind, Include, SourceConfig};
use crate::files::{destination, select_sources};
use crate::template::{is_template_value, tokens};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// `lpm publish` stops.
    Error,
    /// `lpm publish` goes on and reports it.
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub severity: Severity,
    pub message: String,
}

/// LPM.dev Registry's limits on an lpm.config.json, which a publish past
/// them would only meet there.
const MAX_TEXT: usize = 200;
const MAX_PATH: usize = 512;
const MAX_OPTIONS: usize = 64;
const MAX_RULES: usize = 1_000;
const MAX_SPECS: usize = 200;

/// Checks `config` against `paths`, the package's files as `/`-separated
/// paths from its root. `dependency_name` reads a dependency specification
/// as `lpm add` does: the package it names, or why `lpm add` refuses it.
/// `read_text` reads a package file as UTF-8 text, or `None` for a binary
/// one; only template rules' files are read. `registry_limits` adds
/// LPM.dev's size limits, for a publish to LPM.dev.
pub fn check(
    config: &SourceConfig,
    paths: &BTreeSet<String>,
    dependency_name: impl Fn(&str) -> Result<String, String>,
    read_text: impl Fn(&str) -> Option<String>,
    registry_limits: bool,
) -> Vec<Problem> {
    let mut checker = Checker {
        config,
        problems: Vec::new(),
        registry_limits,
        template_fields: BTreeSet::new(),
    };
    checker.fields();
    checker.rules(paths);
    checker.dependencies(dependency_name);
    checker.destinations(paths);
    checker.templates(paths, read_text);
    checker.unused_and_undefaulted();
    checker.problems
}

struct Checker<'a> {
    config: &'a SourceConfig,
    problems: Vec<Problem>,
    registry_limits: bool,
    /// The string questions template tokens name.
    template_fields: BTreeSet<&'a str>,
}

impl<'a> Checker<'a> {
    fn error(&mut self, message: String) {
        self.problems.push(Problem {
            severity: Severity::Error,
            message,
        });
    }

    fn warning(&mut self, message: String) {
        self.problems.push(Problem {
            severity: Severity::Warning,
            message,
        });
    }

    fn text_limit(&mut self, location: &str, text: &str, limit: usize) {
        if self.registry_limits && text.encode_utf16().count() > limit {
            self.error(format!(
                "{location} is longer than the {limit} characters LPM.dev accepts"
            ));
        }
    }

    fn fields(&mut self) {
        let config = self.config;
        if let Some(alias) = &config.import_alias {
            self.text_limit("importAlias", alias, MAX_TEXT);
        }
        for (key, field) in config.fields() {
            if let Some(label) = &field.label {
                self.text_limit(&format!("configSchema.{key}.label"), label, MAX_TEXT);
            }
            if self.registry_limits && field.options.len() > MAX_OPTIONS {
                self.error(format!(
                    "configSchema.{key} lists more than the {MAX_OPTIONS} options LPM.dev accepts"
                ));
            }
            let mut seen = BTreeSet::new();
            for option in &field.options {
                let value = option.value();
                self.text_limit(&format!("an option of configSchema.{key}"), value, MAX_TEXT);
                self.text_limit(
                    &format!("an option label of configSchema.{key}"),
                    option.label(),
                    MAX_TEXT,
                );
                if value.is_empty() || value.contains(',') || value.trim() != value {
                    self.error(format!(
                        "option '{value}' of configSchema.{key} can't be chosen: an answer is \
                         trimmed and split at commas, and an empty one means none"
                    ));
                }
                if !seen.insert(value) {
                    self.error(format!(
                        "configSchema.{key} lists option '{value}' more than once"
                    ));
                }
            }
            if let Some(default) = &field.default
                && let Err(reason) = self.valid_answer(key, field, default)
            {
                self.error(format!("configSchema.{key}.default {reason}"));
            }
        }
        for (key, value) in &config.default_config {
            match config.field(key) {
                Some(field) => {
                    if let Err(reason) = self.valid_answer(key, field, value) {
                        self.error(format!("defaultConfig.{key} {reason}"));
                    }
                }
                None if config.fields.is_some() => {
                    self.error(format!(
                        "defaultConfig.{key} names no question in configSchema"
                    ));
                }
                None => {}
            }
        }
    }

    fn valid_answer(&self, key: &str, field: &Field, value: &ConfigValue) -> Result<(), String> {
        let answer = value.as_answer();
        if answer.is_empty() && !field.is_multi_select() {
            return Ok(());
        }
        canonical_answer(key, field, &answer)
            .map(drop)
            .map_err(|_| match field.kind {
                FieldKind::Boolean => "must be true or false".to_string(),
                _ => format!(
                    "must be one of its options: {}",
                    field.option_values().collect::<Vec<_>>().join(", ")
                ),
            })
    }

    /// Whether a condition or a `dependencies` key's value is one the
    /// field can take.
    fn expectation(&mut self, location: &str, key: &str, expected: &str) {
        let config = self.config;
        let Some(fields) = &config.fields else {
            return;
        };
        let Some(field) = fields.get(key) else {
            self.error(format!(
                "{location} names '{key}', which configSchema doesn't declare"
            ));
            return;
        };
        let fits = match field.kind {
            FieldKind::Boolean => matches!(expected, "true" | "false"),
            FieldKind::Select => field.has_option(expected),
            FieldKind::String => true,
        };
        if !fits {
            self.error(format!(
                "{location} expects '{key}' to be '{expected}', which it can never be"
            ));
        }
    }

    fn rules(&mut self, paths: &BTreeSet<String>) {
        let config = self.config;
        let Some(rules) = &config.files else {
            return;
        };
        if self.registry_limits && rules.len() > MAX_RULES {
            self.error(format!(
                "files lists more than the {MAX_RULES} rules LPM.dev accepts"
            ));
        }
        for (index, rule) in rules.iter().enumerate() {
            let location = format!("files[{index}]");
            self.text_limit(&format!("{location}.src"), &rule.src, MAX_PATH);
            if let Some(dest) = &rule.dest {
                self.text_limit(&format!("{location}.dest"), dest, MAX_PATH);
                if leaves_its_folder(dest) {
                    self.error(format!(
                        "{location}.dest '{dest}' points outside the install folder, which lpm add refuses"
                    ));
                }
            }
            match (&rule.condition, rule.include) {
                (Some(_), Include::Always | Include::Never) => self.error(format!(
                    "{location} has a condition, but lpm add only reads it with \"include\": \"when\""
                )),
                (Some(condition), Include::When) => {
                    for (key, expected) in condition {
                        for value in expected.values() {
                            self.expectation(&format!("{location}.condition"), key, &value.as_answer());
                        }
                    }
                }
                (None, _) => {}
            }
            if leaves_its_folder(&rule.src) {
                self.error(format!(
                    "{location}.src '{}' points outside the package, which lpm add refuses",
                    rule.src
                ));
            } else if rule.include != Include::Never && select_sources(&rule.src, paths).is_empty()
            {
                self.error(format!(
                    "{location}.src '{}' names no file in the package",
                    rule.src
                ));
            }
        }
    }

    fn dependencies(&mut self, dependency_name: impl Fn(&str) -> Result<String, String>) {
        let config = self.config;
        let mut specs: Vec<(String, &str)> = Vec::new();
        for (map, section) in [
            (config.dependencies.as_ref(), "dependencies"),
            (config.dev_dependencies.as_ref(), "devDependencies"),
        ] {
            let Some(map) = map else { continue };
            for (key, branches) in map {
                for (answer, list) in branches {
                    let location = format!("{section}.{key}.{answer}");
                    self.expectation(section, key, answer);
                    specs.extend(list.iter().map(|spec| (location.clone(), spec.as_str())));
                }
            }
        }
        for (index, rule) in config.files.iter().flatten().enumerate() {
            for (list, section) in [
                (rule.dependencies.as_deref(), "dependencies"),
                (rule.dev_dependencies.as_deref(), "devDependencies"),
            ] {
                let location = format!("files[{index}].{section}");
                specs.extend(
                    list.into_iter()
                        .flatten()
                        .map(|spec| (location.clone(), spec.as_str())),
                );
            }
        }

        let mut lists: BTreeMap<&str, usize> = BTreeMap::new();
        for (location, _) in &specs {
            *lists.entry(location).or_default() += 1;
        }
        for (location, count) in lists {
            if self.registry_limits && count > MAX_SPECS {
                self.error(format!(
                    "{location} lists more than the {MAX_SPECS} dependencies LPM.dev accepts"
                ));
            }
        }
        let mut by_name: HashMap<String, &str> = HashMap::new();
        for (location, spec) in &specs {
            self.text_limit(&format!("a dependency in {location}"), spec, MAX_TEXT);
            match dependency_name(spec) {
                Err(reason) => self.error(format!("{location}: {reason}")),
                Ok(name) => match by_name.get(&name) {
                    Some(first) if first != spec => self.error(format!(
                        "{location} asks for '{spec}' where another declaration asks for \
                         '{first}': name one range for {name}"
                    )),
                    Some(_) => {}
                    None => {
                        by_name.insert(name, spec);
                    }
                },
            }
        }
    }

    /// Two rules that copy to one destination stop `lpm add`, and so does
    /// a file copied where another is copied into as a folder. Destinations
    /// are compared as the install folder names them: `.` segments and
    /// separators normalized, and letter case ignored. The default answers
    /// are checked, then each answer one field can take while the others
    /// keep their defaults.
    fn destinations(&mut self, paths: &BTreeSet<String>) {
        let config = self.config;
        let Some(rules) = &config.files else {
            return;
        };
        let targets: Vec<Vec<(String, String)>> = rules
            .iter()
            .map(|rule| {
                if rule.include == Include::Never || leaves_its_folder(&rule.src) {
                    return Vec::new();
                }
                select_sources(&rule.src, paths)
                    .into_iter()
                    .map(|source| {
                        let target = destination(&rule.src, rule.dest.as_deref(), &source);
                        let identity = path_identity(&target);
                        (target, identity)
                    })
                    .collect()
            })
            .collect();
        let defaults = default_answers(config);
        let mut reported = BTreeSet::new();
        for answers in std::iter::once(defaults.clone()).chain(variations(config, &defaults)) {
            let selection = Selection::new(config, &answers);
            let mut copied: HashMap<&str, (usize, &str)> = HashMap::new();
            // Destinations in rule order, so reports don't depend on hashing.
            let mut order: Vec<&str> = Vec::new();
            for (index, rule) in rules.iter().enumerate() {
                if !selection.includes(rule) {
                    continue;
                }
                for (target, identity) in &targets[index] {
                    match copied.get(identity.as_str()) {
                        Some(&(first, _)) => {
                            if first != index && reported.insert(identity.clone()) {
                                self.error(format!(
                                    "files[{first}] and files[{index}] both copy to '{target}' \
                                     with the answers {}, which lpm add refuses",
                                    describe(&answers)
                                ));
                            }
                        }
                        None => {
                            copied.insert(identity, (index, target));
                            order.push(identity);
                        }
                    }
                }
            }
            for identity in &order {
                let (index, target) = copied[identity];
                let mut folder = *identity;
                while let Some((parent, _)) = folder.rsplit_once('/') {
                    folder = parent;
                    if let Some(&(file_index, file)) = copied.get(folder)
                        && reported.insert(format!("{folder}/"))
                    {
                        self.error(format!(
                            "files[{file_index}] copies the file '{file}' where files[{index}] \
                             copies '{target}' into it as a folder, with the answers {}, which \
                             lpm add refuses",
                            describe(&answers)
                        ));
                    }
                }
            }
        }
    }

    fn templates(&mut self, paths: &BTreeSet<String>, read_text: impl Fn(&str) -> Option<String>) {
        let config = self.config;
        let Some(rules) = &config.files else {
            return;
        };
        let mut reported = BTreeSet::new();
        for (index, rule) in rules.iter().enumerate() {
            if rule.include == Include::Never || leaves_its_folder(&rule.src) {
                continue;
            }
            if !rule.template {
                if rule
                    .dest
                    .as_deref()
                    .is_some_and(|dest| !tokens(dest).is_empty())
                {
                    self.warning(format!(
                        "files[{index}].dest holds a template token, but lpm add only fills it \
                         with \"template\": true"
                    ));
                }
                continue;
            }
            let mut found = false;
            for source in select_sources(&rule.src, paths) {
                let target = destination(&rule.src, rule.dest.as_deref(), &source);
                let text = read_text(&normal_path(&source)).unwrap_or_default();
                for token in tokens(&target).into_iter().chain(tokens(&text)) {
                    found = true;
                    let body = token.body;
                    match config.token_field(body) {
                        Some((key, _))
                            if config
                                .field(key)
                                .is_some_and(|field| field.kind == FieldKind::String) =>
                        {
                            self.template_fields.insert(key);
                        }
                        Some((key, _)) => {
                            if reported.insert((index, body.to_string())) {
                                self.error(format!(
                                    "files[{index}] has the token '__lpm_{body}__', but '{key}' \
                                     isn't a string question, and only a string answer fills a template"
                                ));
                            }
                        }
                        None => {
                            if reported.insert((index, body.to_string())) {
                                self.error(format!(
                                    "files[{index}] has the token '__lpm_{body}__', which names no \
                                     question in configSchema"
                                ));
                            }
                        }
                    }
                }
            }
            if !found {
                self.warning(format!(
                    "files[{index}] is a template, but neither its paths nor its files hold a token"
                ));
            }
        }
        let fields: Vec<&str> = self.template_fields.iter().copied().collect();
        for key in fields {
            if config
                .default_answer(key)
                .is_some_and(|value| !value.is_empty() && !is_template_value(&value))
            {
                self.error(format!(
                    "the default of '{key}' can't fill a template: an answer that does takes a \
                     letter followed by up to {} letters, digits, '_' or '-'",
                    crate::MAX_TEMPLATE_VALUE - 1
                ));
            }
        }
    }

    fn unused_and_undefaulted(&mut self) {
        let config = self.config;
        let mut used = BTreeSet::new();
        for rule in config.files.iter().flatten() {
            if rule.include == Include::When {
                used.extend(rule.condition.iter().flatten().map(|(key, _)| key.as_str()));
            }
        }
        for map in [&config.dependencies, &config.dev_dependencies]
            .into_iter()
            .flatten()
        {
            used.extend(map_keys(map));
        }
        let needs_current_cli = config.uses_new_rules();
        if needs_current_cli {
            self.warning(format!(
                "this lpm.config.json uses rules LPM CLI before {} refuses (file rules' \
                 dependencies, the devDependencies map, listed condition values or templates), so \
                 consumers need {} or newer to add the package",
                crate::NEW_RULES_MINIMUM_CLI,
                crate::NEW_RULES_MINIMUM_CLI
            ));
        }
        for (key, field) in config.fields() {
            let has_default = config.default_answer(key).is_some();
            if !needs_current_cli && used.contains(key) && !field.required && !has_default {
                self.warning(format!(
                    "'{key}' has no default, and older lpm versions read an unanswered '{key}' \
                     differently; a default makes every version deliver the same files"
                ));
            }
            if field.kind == FieldKind::String
                && !used.contains(key)
                && !self.template_fields.contains(key)
            {
                self.warning(format!(
                    "'{key}' asks for text, but no condition, dependency or template uses the answer"
                ));
            }
        }
    }
}

fn map_keys(map: &DependencyMap) -> impl Iterator<Item = &str> {
    map.keys().map(String::as_str)
}

/// A destination as the install folder names it, for comparing two: its
/// names joined by `/`, without empty or `.` names, in lowercase, as a
/// case-insensitive file system sees it.
fn path_identity(path: &str) -> String {
    let mut identity = String::with_capacity(path.len());
    for name in path
        .split(['/', '\\'])
        .filter(|name| !name.is_empty() && *name != ".")
    {
        if !identity.is_empty() {
            identity.push('/');
        }
        // Letter by letter, as `lpm add` compares names: a final Σ stays σ.
        identity.extend(name.chars().flat_map(char::to_lowercase));
    }
    identity
}

/// A path as the package's file list spells it, without `.` segments.
fn normal_path(path: &str) -> String {
    path.split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether a path is absolute or climbs out of the folder it's read from.
fn leaves_its_folder(path: &str) -> bool {
    let path = path.replace('\\', "/");
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.split('/').any(|segment| segment == "..")
        || bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// The answers `lpm add --yes` takes when nothing is saved: the defaults,
/// and a required boolean's `false` or a required select's only option.
fn default_answers(config: &SourceConfig) -> Answers {
    let mut answers = Answers::new();
    for (key, field) in config.fields() {
        let value = config
            .default_answer(key)
            .map(|value| value.into_owned())
            .or_else(|| match field.kind {
                FieldKind::Boolean if field.required => Some("false".to_string()),
                FieldKind::Select if field.required && field.options.len() == 1 => {
                    Some(field.options[0].value().to_string())
                }
                _ => None,
            });
        if let Some(value) = value
            && let Ok(value) = canonical_answer(key, field, &value)
        {
            answers.insert(key.to_string(), value);
        }
    }
    answers
}

/// The defaults with one field answered otherwise, for each other answer a
/// boolean or a single select can take.
fn variations<'c>(
    config: &'c SourceConfig,
    defaults: &'c Answers,
) -> impl Iterator<Item = Answers> + 'c {
    config.fields().flat_map(move |(key, field)| {
        let values: Vec<String> = match field.kind {
            FieldKind::Boolean => vec!["true".into(), "false".into()],
            FieldKind::Select if !field.multi_select => {
                let mut values: Vec<String> = field.option_values().map(str::to_string).collect();
                if !field.required {
                    values.push(String::new());
                }
                values
            }
            _ => Vec::new(),
        };
        values
            .into_iter()
            .filter(move |value| defaults.get(key) != Some(value))
            .map(move |value| {
                let mut answers = defaults.clone();
                answers.insert(key.to_string(), value);
                answers
            })
    })
}

fn describe(answers: &Answers) -> String {
    if answers.is_empty() {
        return "left unanswered".to_string();
    }
    answers
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn problems(document: serde_json::Value, files: &[&str]) -> Vec<Problem> {
        problems_with_text(document, files, &[])
    }

    fn problems_with_text(
        document: serde_json::Value,
        files: &[&str],
        texts: &[(&str, &str)],
    ) -> Vec<Problem> {
        let config = SourceConfig::from_validated(document).unwrap();
        let paths = files.iter().map(|path| path.to_string()).collect();
        let texts: HashMap<String, String> = texts
            .iter()
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect();
        let read_text = move |path: &str| texts.get(path).cloned();
        check(
            &config,
            &paths,
            |spec| {
                if spec.contains("workspace:") {
                    return Err("a dependency must come from a registry".to_string());
                }
                Ok(spec
                    .get(1..)
                    .and_then(|rest| rest.find('@'))
                    .map_or(spec, |at| &spec[..at + 1])
                    .to_string())
            },
            read_text,
            true,
        )
    }

    fn errors(problems: &[Problem]) -> Vec<&str> {
        problems
            .iter()
            .filter(|problem| problem.severity == Severity::Error)
            .map(|problem| problem.message.as_str())
            .collect()
    }

    fn warnings(problems: &[Problem]) -> Vec<&str> {
        problems
            .iter()
            .filter(|problem| problem.severity == Severity::Warning)
            .map(|problem| problem.message.as_str())
            .collect()
    }

    #[test]
    fn a_consistent_config_has_no_errors() {
        let found = problems(
            json!({
                "configSchema": {
                    "parts": {"type": "select", "multiSelect": true, "options": ["cn", "slug"], "default": "cn,slug"},
                    "dates": {"type": "select", "options": ["intl", "dayjs"], "default": "intl"},
                    "tests": {"type": "boolean", "default": false}
                },
                "files": [
                    {"src": "cn.ts", "include": "when", "condition": {"parts": "cn"}, "dependencies": ["clsx@^2"]},
                    {"src": "slug.ts", "include": "when", "condition": {"parts": "slug"}},
                    {"src": "intl.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "intl"}},
                    {"src": "dayjs.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "dayjs"}, "dependencies": ["dayjs@^1"]},
                    {"src": "tests/**", "dest": "__tests__", "include": "when", "condition": {"tests": true}, "devDependencies": ["vitest@^5"]},
                    {"src": "examples/**", "include": "never"}
                ]
            }),
            &[
                "cn.ts",
                "slug.ts",
                "intl.ts",
                "dayjs.ts",
                "tests/cn.test.ts",
            ],
        );

        assert!(errors(&found).is_empty(), "{found:?}");
        assert_eq!(
            warnings(&found).len(),
            1,
            "only the minimum LPM CLI: {found:?}"
        );
    }

    #[test]
    fn a_condition_without_include_when_is_an_error() {
        let found = problems(
            json!({
                "configSchema": {"tests": {"type": "boolean", "default": false}},
                "files": [{"src": "a.ts", "condition": {"tests": true}}]
            }),
            &["a.ts"],
        );

        assert_eq!(
            errors(&found),
            ["files[0] has a condition, but lpm add only reads it with \"include\": \"when\""]
        );
    }

    #[test]
    fn conditions_and_dependency_keys_must_name_declared_questions_and_answers_they_can_take() {
        let found = problems(
            json!({
                "configSchema": {
                    "dates": {"type": "select", "options": ["intl"], "default": "intl"},
                    "tests": {"type": "boolean", "default": false}
                },
                "files": [
                    {"src": "a.ts", "include": "when", "condition": {"dates": ["intl", "moment"]}},
                    {"src": "a.ts", "dest": "b.ts", "include": "when", "condition": {"typo": "x", "tests": "yes"}}
                ],
                "dependencies": {"dates": {"luxon": ["luxon@^3"]}}
            }),
            &["a.ts"],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0].condition expects 'dates' to be 'moment', which it can never be",
                "files[1].condition names 'typo', which configSchema doesn't declare",
                "files[1].condition expects 'tests' to be 'yes', which it can never be",
                "dependencies expects 'dates' to be 'luxon', which it can never be",
            ]
        );
    }

    #[test]
    fn defaults_and_options_must_be_answers_lpm_add_can_take() {
        let found = problems(
            json!({
                "configSchema": {
                    "theme": {"type": "select", "options": ["dark", "a,b", " x", "dark"], "default": "light"},
                    "flag": {"type": "boolean", "default": "maybe"}
                },
                "defaultConfig": {"missing": true}
            }),
            &[],
        );

        assert_eq!(
            errors(&found),
            [
                "option 'a,b' of configSchema.theme can't be chosen: an answer is trimmed and split at commas, and an empty one means none",
                "option ' x' of configSchema.theme can't be chosen: an answer is trimmed and split at commas, and an empty one means none",
                "configSchema.theme lists option 'dark' more than once",
                "configSchema.theme.default must be one of its options: dark, a,b,  x, dark",
                "configSchema.flag.default must be true or false",
                "defaultConfig.missing names no question in configSchema",
            ]
        );
    }

    #[test]
    fn a_source_that_names_no_shipped_file_or_leaves_the_package_is_an_error() {
        let found = problems(
            json!({"files": [
                {"src": "missing.ts"},
                {"src": "lib/*.ts"},
                {"src": "../secret"},
                {"src": "a.ts", "dest": "../../escape.ts"},
                {"src": "gone/**", "include": "never"}
            ]}),
            &["a.ts", "lib/readme.md"],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0].src 'missing.ts' names no file in the package",
                "files[1].src 'lib/*.ts' names no file in the package",
                "files[2].src '../secret' points outside the package, which lpm add refuses",
                "files[3].dest '../../escape.ts' points outside the install folder, which lpm add refuses",
            ]
        );
    }

    #[test]
    fn variants_that_share_a_destination_under_one_answer_are_an_error() {
        let found = problems(
            json!({
                "configSchema": {
                    "dates": {"type": "select", "options": ["intl", "dayjs"], "default": "intl"},
                    "tests": {"type": "boolean", "default": false}
                },
                "files": [
                    {"src": "intl.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "intl"}},
                    {"src": "test.ts", "dest": "Date.ts", "include": "when", "condition": {"tests": true}}
                ]
            }),
            &["intl.ts", "test.ts"],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0] and files[1] both copy to 'Date.ts' with the answers dates=intl&tests=true, which lpm add refuses"
            ]
        );
    }

    #[test]
    fn dependency_specs_must_parse_and_agree_on_one_range_per_package() {
        let found = problems(
            json!({
                "configSchema": {"tests": {"type": "boolean", "default": true}},
                "files": [
                    {"src": "a.ts", "dependencies": ["clsx@^2", "local@workspace:*"]},
                    {"src": "a.ts", "dest": "b.ts", "devDependencies": ["clsx@^1"]}
                ],
                "devDependencies": {"tests": {"true": ["clsx@^2"]}}
            }),
            &["a.ts"],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0].dependencies: a dependency must come from a registry",
                "files[1].devDependencies asks for 'clsx@^1' where another declaration asks for 'clsx@^2': name one range for clsx",
            ]
        );
    }

    #[test]
    fn an_optional_question_without_a_default_and_an_unused_text_question_are_warnings() {
        let found = problems(
            json!({
                "configSchema": {
                    "tests": {"type": "boolean"},
                    "name": {"type": "string", "default": "x"}
                },
                "files": [{"src": "a.ts", "include": "when", "condition": {"tests": true}}]
            }),
            &["a.ts"],
        );

        assert!(errors(&found).is_empty(), "{found:?}");
        assert_eq!(
            warnings(&found),
            [
                "'tests' has no default, and older lpm versions read an unanswered 'tests' differently; a default makes every version deliver the same files",
                "'name' asks for text, but no condition, dependency or template uses the answer",
            ]
        );
    }

    #[test]
    fn a_file_copied_where_another_needs_a_folder_and_dot_spelled_twins_collide() {
        let found = problems(
            json!({"files": [
                {"src": "a.ts", "dest": "lib"},
                {"src": "b.ts", "dest": "lib/index.ts"},
                {"src": "c.ts", "dest": "./out/c.ts"},
                {"src": "d.ts", "dest": "out//C.ts"}
            ]}),
            &["a.ts", "b.ts", "c.ts", "d.ts"],
        );

        let errors = errors(&found);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.contains(&"files[2] and files[3] both copy to 'out//C.ts' with the answers left unanswered, which lpm add refuses"), "{errors:?}");
        assert!(errors.contains(&"files[0] copies the file 'lib' where files[1] copies 'lib/index.ts' into it as a folder, with the answers left unanswered, which lpm add refuses"), "{errors:?}");
    }

    #[test]
    fn a_folder_conflict_names_the_first_rule_that_copies_into_it_every_time() {
        let document = json!({"files": [
            {"src": "a.ts", "dest": "lib"},
            {"src": "b.ts", "dest": "lib/b.ts"},
            {"src": "c.ts", "dest": "lib/c.ts"},
            {"src": "d.ts", "dest": "lib/d.ts"}
        ]});

        for _ in 0..20 {
            let found = problems(document.clone(), &["a.ts", "b.ts", "c.ts", "d.ts"]);
            assert_eq!(
                errors(&found),
                [
                    "files[0] copies the file 'lib' where files[1] copies 'lib/b.ts' into it as a folder, with the answers left unanswered, which lpm add refuses"
                ]
            );
        }
    }

    #[test]
    fn destinations_differing_only_in_a_final_sigma_collide_as_lpm_add_compares_them() {
        let found = problems(
            json!({"files": [
                {"src": "a.ts", "dest": "xΣ.ts"},
                {"src": "b.ts", "dest": "xσ.ts"}
            ]}),
            &["a.ts", "b.ts"],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0] and files[1] both copy to 'xσ.ts' with the answers left unanswered, which lpm add refuses"
            ]
        );
    }

    #[test]
    fn new_rules_warn_that_consumers_need_the_current_cli_instead_of_the_older_lpm_warning() {
        let found = problems(
            json!({
                "configSchema": {"tests": {"type": "boolean"}},
                "files": [{"src": "a.ts", "include": "when", "condition": {"tests": [true]}}]
            }),
            &["a.ts"],
        );

        assert_eq!(
            warnings(&found),
            [
                "this lpm.config.json uses rules LPM CLI before 0.90.0 refuses (file rules' dependencies, the devDependencies map, listed condition values or templates), so consumers need 0.90.0 or newer to add the package"
            ]
        );
    }

    #[test]
    fn registry_limits_apply_only_to_a_publish_to_lpm_dev() {
        let config = SourceConfig::from_validated(json!({"importAlias": "x".repeat(201)})).unwrap();

        let found = check(
            &config,
            &BTreeSet::new(),
            |spec| Ok(spec.to_string()),
            |_| None,
            false,
        );

        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn lpm_dev_limits_are_errors_before_publishing() {
        let options: Vec<String> = (0..65).map(|index| format!("o{index}")).collect();
        let found = problems(
            json!({
                "importAlias": "x".repeat(201),
                "configSchema": {"many": {"type": "select", "options": options, "default": "o0"}},
                "files": [{"src": "a.ts", "dest": "d".repeat(513)}]
            }),
            &["a.ts"],
        );

        assert_eq!(
            errors(&found),
            [
                "importAlias is longer than the 200 characters LPM.dev accepts",
                "configSchema.many lists more than the 64 options LPM.dev accepts",
                "files[0].dest is longer than the 512 characters LPM.dev accepts",
            ]
        );
    }

    #[test]
    fn template_tokens_must_name_string_questions_whose_defaults_can_fill_them() {
        let found = problems_with_text(
            json!({
                "configSchema": {
                    "name": {"type": "string", "default": "not a name"},
                    "flag": {"type": "boolean", "default": false}
                },
                "files": [
                    {"src": "templates/**", "dest": "features", "template": true},
                    {"src": "empty.ts", "template": true},
                    {"src": "plain.ts", "dest": "__lpm_name__.ts"}
                ]
            }),
            &["templates/__lpm_name__/index.ts", "empty.ts", "plain.ts"],
            &[(
                "templates/__lpm_name__/index.ts",
                "export const __lpm_name_camel__ = __lpm_flag__ + __lpm_typo__ + __lpm_typo__;",
            )],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0] has the token '__lpm_flag__', but 'flag' isn't a string question, and only a string answer fills a template",
                "files[0] has the token '__lpm_typo__', which names no question in configSchema",
                "the default of 'name' can't fill a template: an answer that does takes a letter followed by up to 63 letters, digits, '_' or '-'",
            ]
        );
        assert_eq!(
            warnings(&found),
            [
                "files[1] is a template, but neither its paths nor its files hold a token",
                "files[2].dest holds a template token, but lpm add only fills it with \"template\": true",
            ]
        );
    }
}
