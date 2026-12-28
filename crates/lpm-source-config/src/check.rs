//! What `lpm publish` checks in a source package's lpm.config.json against
//! the files it ships, so an author finds out before a consumer's `lpm add`
//! does.

use crate::answers::{Answers, Selection, canonical_answer};
use crate::config::{
    ConfigValue, DependencyMap, Field, FieldKind, FileSlot, Include, SourceConfig,
};
use crate::files::{destination, select_sources};
use crate::template::{MAX_TEMPLATE_FILE_BYTES, is_template_value, tokens};
use indexmap::IndexMap;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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

/// The most files the rules may select in all, a file once for each rule
/// that selects it, before the checks stop: past it a crafted config would
/// hold one path per rule and file.
const MAX_SELECTED: usize = 1_000_000;
/// The most rule and destination visits the collision check makes over
/// every answer set it compares.
const MAX_DESTINATION_VISITS: usize = 10_000_000;

/// How much work the checks do on one config before they stop.
#[derive(Clone, Copy)]
struct Limits {
    selected: usize,
    destination_visits: usize,
}

const LIMITS: Limits = Limits {
    selected: MAX_SELECTED,
    destination_visits: MAX_DESTINATION_VISITS,
};

/// LPM.dev Registry's limits on an lpm.config.json, which a publish past
/// them would only meet there.
const MAX_TEXT: usize = 200;
const MAX_PATH: usize = 512;
const MAX_OPTIONS: usize = 1_000;
const MAX_RULES: usize = 5_000;
const MAX_SPECS: usize = 200;

/// A template rule's file as the package ships it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateFile<'t> {
    Text(&'t str),
    /// Not UTF-8 text, which `lpm add` copies as it is.
    Binary,
    /// Larger than [`MAX_TEMPLATE_FILE_BYTES`], which `lpm add` copies as
    /// it is.
    TooLarge,
}

/// The files [`check`] reads through `read_template`: those a template
/// rule selects, as `paths` spells them.
pub fn template_files(config: &SourceConfig, paths: &BTreeSet<String>) -> BTreeSet<String> {
    config
        .files
        .iter()
        .flatten()
        .filter(|rule| rule.template)
        .flat_map(|rule| rule_sources(rule, paths))
        .map(|source| normal_path(&source))
        .collect()
}

/// The answer the checks give the `n`th template question when it has
/// none, so its paths are compared filled. One word reads the same in every
/// case but letter case, so two tokens of one question that differ only by
/// case meet on it, while each question's own word keeps two questions'
/// files apart.
fn sample_answer(n: usize) -> String {
    format!("sample{}", n + 1)
}

/// Checks `config` against `paths`, the package's files as `/`-separated
/// paths from its root. `dependency_name` reads a dependency specification
/// as `lpm add` does: the package it names, or why `lpm add` refuses it.
/// `read_template` reads one of the [`template_files`]. `registry_limits`
/// adds LPM.dev's size limits, for a publish to LPM.dev.
pub fn check<'t>(
    config: &SourceConfig,
    paths: &BTreeSet<String>,
    dependency_name: impl Fn(&str) -> Result<String, String>,
    read_template: impl Fn(&str) -> TemplateFile<'t>,
    registry_limits: bool,
) -> Vec<Problem> {
    check_within(
        config,
        paths,
        dependency_name,
        read_template,
        registry_limits,
        LIMITS,
    )
}

fn check_within<'t>(
    config: &SourceConfig,
    paths: &BTreeSet<String>,
    dependency_name: impl Fn(&str) -> Result<String, String>,
    read_template: impl Fn(&str) -> TemplateFile<'t>,
    registry_limits: bool,
    limits: Limits,
) -> Vec<Problem> {
    let rules = config.files.as_deref().unwrap_or_default();
    let mut sources = Vec::with_capacity(rules.len());
    let mut selected = 0usize;
    for rule in rules {
        if selected > limits.selected {
            break;
        }
        let found = rule_sources(rule, paths);
        selected += found.len();
        sources.push(found);
    }
    let mut checker = Checker {
        config,
        problems: Vec::new(),
        registry_limits,
        template_fields: BTreeSet::new(),
        sources,
        destination_visits: limits.destination_visits,
    };
    checker.fields();
    if selected > limits.selected {
        checker.dependencies(dependency_name);
        checker.error(format!(
            "the file rules select more than {} files in all, counting a file once for each \
             rule that selects it, more than the checks read",
            limits.selected
        ));
        return checker.problems;
    }
    checker.rules();
    checker.dependencies(dependency_name);
    checker.templates(read_template);
    checker.destinations();
    checker.unused_and_undefaulted();
    checker.problems
}

/// The files a rule copies for some answers, as `paths` spells them: none
/// when it never copies or its `src` leaves the package.
pub fn rule_sources(rule: &crate::FileRule, paths: &BTreeSet<String>) -> Vec<String> {
    if rule.include == Include::Never || leaves_its_folder(&rule.src) {
        return Vec::new();
    }
    select_sources(&rule.src, paths)
}

struct Checker<'a> {
    config: &'a SourceConfig,
    problems: Vec<Problem>,
    registry_limits: bool,
    /// The string questions template tokens name.
    template_fields: BTreeSet<&'a str>,
    /// The files each rule copies, by its index.
    sources: Vec<Vec<String>>,
    /// How many rule and destination visits the collision check may make.
    destination_visits: usize,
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
            for option in &field.options {
                let value = option.value();
                if !option.declares_requires() {
                    continue;
                }
                if !field.is_multi_select() {
                    self.error(format!(
                        "option '{value}' of configSchema.{key} declares requires, which is only \
                         supported on multiSelect select fields"
                    ));
                    continue;
                }
                let mut seen_req = BTreeSet::new();
                for req in option.requires() {
                    self.text_limit(
                        &format!("a requires entry of option '{value}' in configSchema.{key}"),
                        req,
                        MAX_TEXT,
                    );
                    if req == value {
                        self.error(format!(
                            "option '{value}' of configSchema.{key} cannot require itself"
                        ));
                    } else if !seen.contains(req.as_str()) {
                        self.error(format!(
                            "option '{value}' of configSchema.{key} requires '{req}', which is \
                             not an option of configSchema.{key}"
                        ));
                    }
                    if !seen_req.insert(req.as_str()) {
                        self.error(format!(
                            "option '{value}' of configSchema.{key} lists '{req}' in requires \
                             more than once"
                        ));
                    }
                }
            }
            if field.is_multi_select() && field.has_requires() {
                // 3-color DFS (0 = unvisited, 1 = visiting, 2 = done) for cycle detection.
                let opt_index: HashMap<&str, usize> = field
                    .options
                    .iter()
                    .enumerate()
                    .map(|(idx, opt)| (opt.value(), idx))
                    .collect();
                let mut color = vec![0u8; field.options.len()];
                let mut reported_cycle = false;
                for start in 0..field.options.len() {
                    if color[start] != 0 || reported_cycle {
                        continue;
                    }
                    let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
                    color[start] = 1;
                    while let Some((node, edge_idx)) = stack.last_mut() {
                        let reqs = field.options[*node].requires();
                        if *edge_idx >= reqs.len() {
                            color[*node] = 2;
                            stack.pop();
                            continue;
                        }
                        let req_name = reqs[*edge_idx].as_str();
                        *edge_idx += 1;
                        let Some(&next) = opt_index.get(req_name) else {
                            continue;
                        };
                        if next == *node {
                            // Self-require already reported above.
                            continue;
                        }
                        match color[next] {
                            0 => {
                                color[next] = 1;
                                stack.push((next, 0));
                            }
                            1 => {
                                self.error(format!(
                                    "configSchema.{key} has a circular requires chain involving '{}'",
                                    field.options[next].value()
                                ));
                                reported_cycle = true;
                                break;
                            }
                            _ => {}
                        }
                    }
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

    fn rules(&mut self) {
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
            } else if rule.include != Include::Never && self.sources[index].is_empty() {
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

    /// Two files copied to one destination stop `lpm add`, and so does a
    /// file copied where another is copied into as a folder. Destinations
    /// are compared as the install folder names them: `.` segments and
    /// separators normalized, and letter case ignored. The default answers
    /// are checked, then each answer one field can take while the others
    /// keep their defaults, then the default answers with every template
    /// question answered its own [`sample_answer`]; a template question left
    /// unanswered takes it too.
    fn destinations(&mut self) {
        let config = self.config;
        let Some(rules) = &config.files else {
            return;
        };
        let targets: Vec<Vec<(String, String)>> = rules
            .iter()
            .zip(&self.sources)
            .map(|(rule, sources)| {
                sources
                    .iter()
                    .map(|source| {
                        let target = destination(&rule.src, rule.dest.as_deref(), source);
                        let identity = path_identity(&target);
                        (target, identity)
                    })
                    .collect()
            })
            .collect();
        let defaults = default_answers(config);
        let samples: Vec<(&str, String)> = self
            .template_fields
            .iter()
            .enumerate()
            .map(|(n, key)| (*key, sample_answer(n)))
            .collect();
        let mut answers = defaults.clone();
        for (key, sample) in &samples {
            let answer = answers.entry((*key).to_string()).or_default();
            if answer.is_empty() {
                answer.clone_from(sample);
            }
        }
        // Only an answer a condition reads can change which rules copy, so
        // only those questions are varied.
        let conditioned: BTreeSet<&str> = rules
            .iter()
            .filter(|rule| rule.include == Include::When)
            .flat_map(|rule| rule.condition.iter().flatten())
            .map(|(key, _)| key.as_str())
            .collect();
        let mut comparison = Comparison {
            rules,
            targets: &targets,
            samples: &samples,
            seen: HashSet::new(),
            reported: BTreeSet::new(),
            visits: 0,
            limit: self.destination_visits,
            cut_short: false,
        };
        // Each answer variation runs as answered, and again with every
        // template question on its sample word.
        let mut bases = vec![answers];
        if !samples.is_empty() {
            let mut sampled = defaults;
            for (key, sample) in &samples {
                sampled.insert((*key).to_string(), sample.clone());
            }
            bases.push(sampled);
        }
        'bases: for mut answers in bases {
            comparison.compare(self, &answers);
            for (key, field) in config.fields() {
                if !conditioned.contains(key) {
                    continue;
                }
                for value in field_values(field) {
                    if answers.get(key) == Some(&value) {
                        continue;
                    }
                    let previous = answers.insert(key.to_string(), value);
                    comparison.compare(self, &answers);
                    match previous {
                        Some(previous) => answers.insert(key.to_string(), previous),
                        None => answers.remove(key),
                    };
                    if comparison.cut_short {
                        break 'bases;
                    }
                }
            }
        }
        if comparison.cut_short {
            self.warning(format!(
                "the rules copy too many files for every combination of answers to be compared \
                 for destinations they share; the checks stopped after {} comparisons",
                self.destination_visits
            ));
        }
    }

    fn templates<'t>(&mut self, read_template: impl Fn(&str) -> TemplateFile<'t>) {
        let config = self.config;
        let Some(rules) = &config.files else {
            return;
        };
        let mut reported = BTreeSet::new();
        let all_sources = std::mem::take(&mut self.sources);
        for (index, (rule, sources)) in rules.iter().zip(&all_sources).enumerate() {
            if !rule.template {
                if let Some(target) = sources
                    .iter()
                    .map(|source| destination(&rule.src, rule.dest.as_deref(), source))
                    .find(|target| tokens(target).next().is_some())
                {
                    self.warning(format!(
                        "files[{index}] copies to '{target}', a path with a template token, but \
                         lpm add fills tokens only in a rule with \"template\": true"
                    ));
                }
                continue;
            }
            let mut found = false;
            let mut too_large = Vec::new();
            for source in sources {
                let target = destination(&rule.src, rule.dest.as_deref(), source);
                let text = match read_template(&normal_path(source)) {
                    TemplateFile::Text(text) => text,
                    TemplateFile::Binary => "",
                    TemplateFile::TooLarge => {
                        too_large.push(source.as_str());
                        ""
                    }
                };
                for token in tokens(&target).chain(tokens(text)) {
                    found = true;
                    let body = token.body;
                    let problem = match config.token_field(body) {
                        Some((key, _))
                            if config
                                .field(key)
                                .is_some_and(|field| field.kind == FieldKind::String) =>
                        {
                            self.template_fields.insert(key);
                            continue;
                        }
                        Some((key, _)) => format!(
                            "files[{index}] has the token '__lpm_{body}__', but '{key}' isn't a \
                             string question, and only a string answer fills a template"
                        ),
                        None => format!(
                            "files[{index}] has the token '__lpm_{body}__', which names no \
                             question in configSchema"
                        ),
                    };
                    if reported.insert((index, body.to_string())) {
                        self.error(problem);
                    }
                }
            }
            for source in too_large {
                self.warning(format!(
                    "files[{index}] ships '{source}', larger than the {} MiB lpm add fills \
                     tokens in, so lpm add copies it as it is",
                    MAX_TEMPLATE_FILE_BYTES / (1024 * 1024)
                ));
            }
            if !found {
                self.warning(format!(
                    "files[{index}] is a template, but neither its paths nor its files hold a token"
                ));
            }
        }
        self.sources = all_sources;
        let fields: Vec<&str> = self.template_fields.iter().copied().collect();
        for key in fields {
            if config
                .default_answer(key)
                .is_some_and(|value| !value.is_empty() && !is_template_value(&value))
            {
                self.error(format!(
                    "the default of '{key}' can't fill a template, which takes {}",
                    crate::template::TEMPLATE_VALUE_RULE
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
        if let Some(min_cli) = config.minimum_cli_version() {
            if min_cli == crate::V2_RULES_MINIMUM_CLI {
                self.warning(format!(
                    "this lpm.config.json uses rules LPM CLI before {} refuses (file rules' slot \
                     or select options' requires), so consumers need {} or newer to add the \
                     package",
                    crate::V2_RULES_MINIMUM_CLI,
                    crate::V2_RULES_MINIMUM_CLI
                ));
            } else {
                self.warning(format!(
                    "this lpm.config.json uses rules LPM CLI before {} refuses (file rules' \
                     dependencies, the devDependencies map, listed condition values or templates), so \
                     consumers need {} or newer to add the package",
                    crate::NEW_RULES_MINIMUM_CLI,
                    crate::NEW_RULES_MINIMUM_CLI
                ));
            }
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
    let path = crate::files::with_forward_slashes(path);
    path.starts_with('/')
        || path.split('/').any(|segment| segment == "..")
        || crate::files::starts_with_drive(&path)
}

/// The answers `lpm add --yes` takes when nothing is saved: the defaults,
/// and a required boolean's `false` or a required select's only option.
pub fn default_answers(config: &SourceConfig) -> Answers {
    let mut answers = Answers::new();
    for (key, field) in config.fields() {
        let value = config
            .default_answer(key)
            .map(|value| value.into_owned())
            .or_else(|| match field.kind {
                FieldKind::Boolean if field.required => Some("false".to_string()),
                FieldKind::Select
                    if !field.multi_select && field.required && field.options.len() == 1 =>
                {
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
/// Each answer a boolean or a single select can take.
fn field_values(field: &Field) -> Vec<String> {
    match field.kind {
        FieldKind::Boolean => vec!["true".into(), "false".into()],
        FieldKind::Select if !field.multi_select => {
            let mut values: Vec<String> = field.option_values().map(str::to_string).collect();
            if !field.required {
                values.push(String::new());
            }
            values
        }
        _ => Vec::new(),
    }
}

/// The destination comparison over answer sets: each set of rules that
/// copy, with its template answers, is compared once, within `limit`
/// visits.
struct Comparison<'r> {
    rules: &'r [crate::FileRule],
    /// Each rule's destinations and their identities, by rule index.
    targets: &'r [Vec<(String, String)>],
    samples: &'r [(&'r str, String)],
    seen: HashSet<(Vec<bool>, Vec<String>)>,
    reported: BTreeSet<String>,
    visits: usize,
    limit: usize,
    cut_short: bool,
}

impl Comparison<'_> {
    fn compare(&mut self, checker: &mut Checker<'_>, answers: &Answers) {
        if self.cut_short {
            return;
        }
        let config = checker.config;
        let selection = Selection::new(config, answers);
        let included: Vec<bool> = self
            .rules
            .iter()
            .map(|rule| selection.includes(rule))
            .collect();
        let cost = self.rules.len()
            + included
                .iter()
                .zip(self.targets)
                .filter(|(includes, _)| **includes)
                .map(|(_, targets)| targets.len())
                .sum::<usize>();
        if self.visits + cost > self.limit {
            self.cut_short = true;
            return;
        }
        self.visits += cost;
        let filled: Vec<String> = self
            .samples
            .iter()
            .map(|(key, _)| answers.get(*key).cloned().unwrap_or_default())
            .collect();
        if !self.seen.insert((included.clone(), filled)) {
            return;
        }
        let has_any_slot = self.rules.iter().any(|rule| rule.slot.is_some());
        let default_slot_dir = |slot: Option<FileSlot>| -> &'static str {
            match slot {
                None | Some(FileSlot::Components) => "components",
                Some(FileSlot::Ui) => "components/ui",
                Some(FileSlot::Hooks) => "hooks",
                Some(FileSlot::Lib | FileSlot::Utils) => "lib",
                Some(FileSlot::Styles) => "styles",
                Some(FileSlot::Root) => "",
            }
        };
        // In rule order, so reports don't depend on hashing.
        let mut copied: IndexMap<Cow<'_, str>, (usize, Cow<'_, str>, Option<FileSlot>)> =
            IndexMap::new();
        for (index, rule) in self.rules.iter().enumerate() {
            if !included[index] {
                continue;
            }
            for (target, identity) in &self.targets[index] {
                let (target, base_identity) = if rule.template {
                    match selection.fill(target) {
                        Cow::Owned(filled) => {
                            let identity = path_identity(&filled);
                            (Cow::Owned(filled), Cow::Owned(identity))
                        }
                        Cow::Borrowed(_) => (
                            Cow::Borrowed(target.as_str()),
                            Cow::Borrowed(identity.as_str()),
                        ),
                    }
                } else {
                    (
                        Cow::Borrowed(target.as_str()),
                        Cow::Borrowed(identity.as_str()),
                    )
                };
                let key: Cow<'_, str> = if has_any_slot {
                    let prefix = default_slot_dir(rule.slot);
                    if prefix.is_empty() {
                        base_identity
                    } else if base_identity.is_empty() {
                        Cow::Borrowed(prefix)
                    } else {
                        Cow::Owned(format!("{prefix}/{base_identity}"))
                    }
                } else {
                    base_identity
                };
                match copied.get(&key) {
                    Some(&(first, _, first_slot)) => {
                        if self.reported.insert(key.clone().into_owned()) {
                            let copiers = if first == index {
                                format!("files[{index}] copies two files")
                            } else {
                                format!("files[{first}] and files[{index}] both copy")
                            };
                            let slot_note = match (first_slot, rule.slot) {
                                (Some(a), Some(b)) if a == b => {
                                    format!(" in slot '{}'", a.as_str())
                                }
                                (a, b) if has_any_slot && a != b => {
                                    format!(" to default path '{key}'")
                                }
                                _ => String::new(),
                            };
                            checker.error(format!(
                                "{copiers} to '{target}'{slot_note} with the answers {}, which lpm add \
                                 refuses",
                                describe(answers)
                            ));
                        }
                    }
                    None => {
                        copied.insert(key, (index, target, rule.slot));
                    }
                }
            }
        }
        for (identity, (index, target, slot)) in &copied {
            let slot_note = slot
                .map(|s| format!(" in slot '{}'", s.as_str()))
                .unwrap_or_default();
            let mut folder: &str = identity;
            while let Some((parent, _)) = folder.rsplit_once('/') {
                folder = parent;
                if let Some((file_index, file, _)) = copied.get(folder)
                    && self.reported.insert(format!("{folder}/"))
                {
                    checker.error(format!(
                        "files[{file_index}] copies the file '{file}' where files[{index}] \
                         copies '{target}' into it as a folder{slot_note}, with the answers {}, which \
                         lpm add refuses",
                        describe(answers)
                    ));
                }
            }
        }
    }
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
        let read_template = |path: &str| {
            texts
                .get(path)
                .map_or(TemplateFile::Binary, |text| TemplateFile::Text(text))
        };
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
            read_template,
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
            |_| TemplateFile::Binary,
            false,
        );

        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn lpm_dev_limits_are_errors_before_publishing() {
        let options: Vec<String> = (0..1_001).map(|index| format!("o{index}")).collect();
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
                "configSchema.many lists more than the 1000 options LPM.dev accepts",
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
                "the default of 'name' can't fill a template, which takes a name of up to 64 characters: a letter, then letters and digits with single '_' or '-' between them, and not one Windows keeps for a device, such as 'con' or 'com1'",
            ]
        );
        assert_eq!(
            warnings(&found),
            [
                "files[1] is a template, but neither its paths nor its files hold a token",
                "files[2] copies to '__lpm_name__.ts', a path with a template token, but lpm add fills tokens only in a rule with \"template\": true",
                "this lpm.config.json uses rules LPM CLI before 0.90.0 refuses (file rules' dependencies, the devDependencies map, listed condition values or templates), so consumers need 0.90.0 or newer to add the package",
            ]
        );
    }

    #[test]
    fn a_token_in_a_file_name_a_plain_rule_copies_is_reported() {
        let found = problems(
            json!({
                "configSchema": {"name": {"type": "string", "default": "invoice"}},
                "files": [{"src": "components/**"}]
            }),
            &["components/__lpm_name__.tsx", "components/index.ts"],
        );

        assert_eq!(
            warnings(&found),
            [
                "files[0] copies to 'components/__lpm_name__.tsx', a path with a template token, but lpm add fills tokens only in a rule with \"template\": true",
                "'name' asks for text, but no condition, dependency or template uses the answer",
            ]
        );
    }

    #[test]
    fn a_template_file_too_large_to_fill_is_reported() {
        let config = SourceConfig::from_validated(json!({
            "configSchema": {"name": {"type": "string", "default": "invoice"}},
            "files": [{"src": "__lpm_name__.ts", "template": true}]
        }))
        .unwrap();
        let paths = BTreeSet::from(["__lpm_name__.ts".to_string()]);

        let found = check(
            &config,
            &paths,
            |spec| Ok(spec.to_string()),
            |_| TemplateFile::TooLarge,
            false,
        );

        assert!(errors(&found).is_empty(), "{found:?}");
        assert!(
            warnings(&found).contains(
                &"files[0] ships '__lpm_name__.ts', larger than the 64 MiB lpm add fills tokens in, so lpm add copies it as it is"
            ),
            "{found:?}"
        );
    }

    #[test]
    fn filled_template_paths_that_meet_are_refused() {
        let found = problems_with_text(
            json!({
                "configSchema": {
                    "name": {"type": "string", "default": "invoice-item"},
                    "page": {"type": "string"},
                    "index": {"type": "string", "default": "index"}
                },
                "files": [
                    {"src": "a/__lpm_name_kebab__.ts", "dest": "lib/", "template": true},
                    {"src": "b/__lpm_name_snake__.ts", "dest": "lib/", "template": true},
                    {"src": "pages/*", "template": true},
                    {"src": "__lpm_index__.ts", "template": true},
                    {"src": "index.ts"}
                ]
            }),
            &[
                "a/__lpm_name_kebab__.ts",
                "b/__lpm_name_snake__.ts",
                "pages/__lpm_page__.ts",
                "pages/__lpm_page_pascal__.ts",
                "__lpm_index__.ts",
                "index.ts",
            ],
            &[],
        );

        assert_eq!(
            errors(&found),
            [
                "files[2] copies two files to 'pages/Sample3.ts' with the answers index=index&name=invoice-item&page=sample3, which lpm add refuses",
                "files[3] and files[4] both copy to 'index.ts' with the answers index=index&name=invoice-item&page=sample3, which lpm add refuses",
                "files[0] and files[1] both copy to 'lib/sample2.ts' with the answers index=sample1&name=sample2&page=sample3, which lpm add refuses",
            ]
        );
    }

    #[test]
    fn case_suffix_twins_behind_a_condition_meet_on_the_sample_word() {
        let found = problems_with_text(
            json!({
                "configSchema": {
                    "name": {"type": "string", "default": "invoice-item"},
                    "extra": {"type": "boolean", "default": false}
                },
                "files": [
                    {"src": "a/__lpm_name_kebab__.ts", "dest": "lib/", "template": true, "include": "when", "condition": {"extra": true}},
                    {"src": "b/__lpm_name_snake__.ts", "dest": "lib/", "template": true, "include": "when", "condition": {"extra": true}}
                ]
            }),
            &["a/__lpm_name_kebab__.ts", "b/__lpm_name_snake__.ts"],
            &[],
        );

        assert_eq!(
            errors(&found),
            [
                "files[0] and files[1] both copy to 'lib/sample1.ts' with the answers extra=true&name=sample1, which lpm add refuses"
            ]
        );
    }

    #[test]
    fn files_named_by_different_template_questions_stay_apart() {
        let found = problems_with_text(
            json!({
                "configSchema": {
                    "model": {"type": "string", "default": "user"},
                    "service": {"type": "string"}
                },
                "files": [
                    {"src": "src/__lpm_model__.ts", "template": true},
                    {"src": "src/__lpm_service__.ts", "template": true}
                ]
            }),
            &["src/__lpm_model__.ts", "src/__lpm_service__.ts"],
            &[],
        );

        assert!(errors(&found).is_empty(), "{found:?}");
    }

    fn crafted(
        fields: usize,
        rules: usize,
        conditioned: bool,
        files: usize,
    ) -> (SourceConfig, BTreeSet<String>) {
        let options: Vec<String> = (0..64).map(|index| format!("o{index}")).collect();
        let schema: serde_json::Map<String, serde_json::Value> = (0..fields)
            .map(|index| {
                (
                    format!("f{index}"),
                    json!({"type": "select", "options": options, "default": "o0"}),
                )
            })
            .collect();
        let rules: Vec<serde_json::Value> = (0..rules)
            .map(|index| {
                if conditioned {
                    json!({"src": "src/**", "dest": format!("d{index}"), "include": "when", "condition": {format!("f{}", index % fields): "o1"}})
                } else {
                    json!({"src": "src/**", "dest": format!("d{index}")})
                }
            })
            .collect();
        let config =
            SourceConfig::from_validated(json!({"configSchema": schema, "files": rules})).unwrap();
        let paths = (0..files).map(|index| format!("src/f{index}.ts")).collect();
        (config, paths)
    }

    fn timed_check(
        config: &SourceConfig,
        paths: &BTreeSet<String>,
        limits: Limits,
    ) -> (Vec<Problem>, std::time::Duration) {
        let start = std::time::Instant::now();
        let found = check_within(
            config,
            paths,
            |spec| Ok(spec.to_string()),
            |_| TemplateFile::Binary,
            false,
            limits,
        );
        (found, start.elapsed())
    }

    #[test]
    fn questions_no_condition_reads_add_no_comparisons() {
        let (config, paths) = crafted(290, 1000, false, 100);

        let (found, took) = timed_check(&config, &paths, LIMITS);

        assert!(errors(&found).is_empty(), "{found:?}");
        // Comparing every option of every question took a minute and a half
        // in a release build; one comparison takes milliseconds.
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
    }

    #[test]
    fn comparing_destinations_stops_within_its_budget() {
        let (config, paths) = crafted(30, 100, true, 20);
        let limits = Limits {
            destination_visits: 20_000,
            ..LIMITS
        };

        let (found, _) = timed_check(&config, &paths, limits);

        assert!(
            warnings(&found)
                .iter()
                .any(|warning| warning.contains("the checks stopped after 20000 comparisons")),
            "{found:?}"
        );
        let (whole, _) = timed_check(&config, &paths, LIMITS);
        assert!(
            !warnings(&whole)
                .iter()
                .any(|warning| warning.contains("the checks stopped")),
            "{whole:?}"
        );
    }

    #[test]
    fn rules_that_select_too_many_files_in_all_stop_the_checks() {
        let (config, paths) = crafted(1, 3, false, 400);
        let limits = Limits {
            selected: 1_000,
            ..LIMITS
        };

        let (found, _) = timed_check(&config, &paths, limits);

        assert_eq!(
            errors(&found),
            [
                "the file rules select more than 1000 files in all, counting a file once for each rule that selects it, more than the checks read"
            ]
        );
    }

    #[test]
    fn template_files_are_those_template_rules_copy() {
        let config = SourceConfig::from_validated(json!({
            "files": [
                {"src": "./templates/*", "template": true},
                {"src": "never.ts", "include": "never", "template": true},
                {"src": "plain.ts"}
            ]
        }))
        .unwrap();
        let paths = ["templates/a.ts", "templates/b.bin", "never.ts", "plain.ts"]
            .into_iter()
            .map(str::to_string)
            .collect();

        assert_eq!(
            template_files(&config, &paths),
            BTreeSet::from(["templates/a.ts".to_string(), "templates/b.bin".to_string()])
        );
    }

    #[test]
    fn requires_validation_rejects_non_multiselect_unknown_self_duplicate_and_cycles() {
        let found = problems(
            json!({
                "configSchema": {
                    "single": {
                        "type": "select",
                        "options": [
                            "a",
                            {"value": "b", "requires": ["a"]}
                        ]
                    },
                    "parts": {
                        "type": "select",
                        "multiSelect": true,
                        "options": [
                            {"value": "self-ref", "requires": ["self-ref"]},
                            {"value": "missing-ref", "requires": ["ghost", "ghost"]},
                            {"value": "a", "requires": ["b"]},
                            {"value": "b", "requires": ["c"]},
                            {"value": "c", "requires": ["a"]}
                        ]
                    }
                }
            }),
            &[],
        );

        let errs = errors(&found);
        assert!(
            errs.iter().any(|e| e.contains("configSchema.single")
                && e.contains("only supported on multiSelect")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("'self-ref'") && e.contains("cannot require itself")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("requires 'ghost'") && e.contains("not an option")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("lists 'ghost' in requires more than once")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("circular requires chain")),
            "{errs:?}"
        );
    }

    #[test]
    fn slot_and_requires_warn_that_consumers_need_v2_minimum_cli() {
        let found = problems(
            json!({
                "files": [{"src": "button.tsx", "slot": "ui"}]
            }),
            &["button.tsx"],
        );

        assert!(errors(&found).is_empty(), "{found:?}");
        assert!(
            warnings(&found)
                .iter()
                .any(|w| w.contains(crate::V2_RULES_MINIMUM_CLI) && w.contains("slot")),
            "{found:?}"
        );
    }

    #[test]
    fn same_destination_in_different_slots_is_allowed_while_same_slot_collides() {
        let distinct_slots = problems(
            json!({
                "files": [
                    {"src": "ui/index.ts", "dest": "index.ts", "slot": "ui"},
                    {"src": "hooks/index.ts", "dest": "index.ts", "slot": "hooks"}
                ]
            }),
            &["ui/index.ts", "hooks/index.ts"],
        );
        assert!(errors(&distinct_slots).is_empty(), "{distinct_slots:?}");

        let same_slot = problems(
            json!({
                "files": [
                    {"src": "a.ts", "dest": "index.ts", "slot": "ui"},
                    {"src": "b.ts", "dest": "index.ts", "slot": "ui"}
                ]
            }),
            &["a.ts", "b.ts"],
        );
        assert!(
            errors(&same_slot)
                .iter()
                .any(|e| e.contains("in slot 'ui'") && e.contains("index.ts")),
            "{same_slot:?}"
        );
    }

    #[test]
    fn one_thousand_options_within_v2_registry_limit_pass_check() {
        let options: Vec<String> = (0..1_000).map(|i| format!("c{i}")).collect();
        let found = problems(
            json!({
                "configSchema": {
                    "components": {
                        "type": "select",
                        "multiSelect": true,
                        "options": options,
                        "default": "c0"
                    }
                }
            }),
            &[],
        );
        assert!(errors(&found).is_empty(), "{found:?}");
    }

    #[test]
    fn empty_requires_array_triggers_v2_minimum_cli_and_is_rejected_on_single_select() {
        let found = problems(
            json!({
                "configSchema": {
                    "mode": {
                        "type": "select",
                        "options": [{"value": "a", "requires": []}]
                    }
                }
            }),
            &[],
        );
        assert!(
            errors(&found)
                .iter()
                .any(|e| e.contains("only supported on multiSelect")),
            "{found:?}"
        );
        assert!(
            warnings(&found)
                .iter()
                .any(|w| w.contains(crate::V2_RULES_MINIMUM_CLI)),
            "{found:?}"
        );
    }

    #[test]
    fn default_overlapping_slots_lib_utils_and_components_ui_are_flagged_as_collisions() {
        let lib_utils = problems(
            json!({
                "files": [
                    {"src": "a.ts", "dest": "index.ts", "slot": "lib"},
                    {"src": "b.ts", "dest": "index.ts", "slot": "utils"}
                ]
            }),
            &["a.ts", "b.ts"],
        );
        assert!(
            errors(&lib_utils)
                .iter()
                .any(|e| e.contains("lib/index.ts")),
            "{lib_utils:?}"
        );

        let ui_comp = problems(
            json!({
                "files": [
                    {"src": "a.ts", "dest": "button.tsx", "slot": "ui"},
                    {"src": "b.ts", "dest": "ui/button.tsx", "slot": "components"}
                ]
            }),
            &["a.ts", "b.ts"],
        );
        assert!(
            errors(&ui_comp)
                .iter()
                .any(|e| e.contains("components/ui/button.tsx")),
            "{ui_comp:?}"
        );
    }
}
