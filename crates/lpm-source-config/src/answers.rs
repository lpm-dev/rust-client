use crate::config::{
    ConditionValue, DependencyMap, Field, FieldKind, FileRule, Include, SourceConfig,
};
use indexmap::IndexMap;
use lpm_common::LpmError;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Answers by field, spelled as in `?field=value`: a boolean is `true` or
/// `false`, a multi-select's options are joined by commas, and an empty
/// value is an explicit "none".
pub type Answers = BTreeMap<String, String>;

/// Maximum number of options a non-required, undefaulted `multiSelect` field
/// may have before unattended runs (`--yes` / CI / `--json`) require an
/// explicit selection instead of silently selecting every option.
pub const LARGE_MULTI_SELECT_THRESHOLD: usize = 10;

/// Operator used in an inline `?field<op>value` configuration parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigOp {
    /// `?field=value` — replace the field's answer.
    Set,
    /// `?field+=a,b` — merge options onto the existing selection (starts empty on first install).
    Add,
    /// `?field-=a,b` — remove options from the existing selection (preserving options required by kept selections).
    Remove,
}

/// A parsed inline configuration entry from a package spec's `?query` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineAnswer {
    pub op: ConfigOp,
    pub value: String,
}

/// Inline configuration operations keyed by field name.
pub type InlineConfig = BTreeMap<String, InlineAnswer>;

/// Result of applying [`InlineConfig`] operations against a package's schema
/// and saved answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedInlineConfig {
    pub answers: Answers,
    /// Explanatory notes when `-=` kept options still required by another kept selection.
    pub notes: Vec<String>,
}

/// Expands `selected` option values in a `multiSelect` field by adding their
/// transitive `requires` closure. Returns unique option values in the field's
/// declaration order; cycles are broken safely via a visited set.
pub fn expand_multi_select_requires<'a>(field: &'a Field, selected: &[&str]) -> Vec<&'a str> {
    if !field.is_multi_select() {
        return Vec::new();
    }
    let mut active: HashSet<&'a str> = HashSet::with_capacity(selected.len());
    let mut queue: VecDeque<&'a str> = VecDeque::with_capacity(selected.len());
    let opt_by_value: HashMap<&'a str, &'a crate::config::SelectOption> =
        field.options.iter().map(|opt| (opt.value(), opt)).collect();
    for &raw in selected {
        if let Some(&opt) = opt_by_value.get(raw)
            && active.insert(opt.value())
        {
            queue.push_back(opt.value());
        }
    }
    while let Some(cur) = queue.pop_front() {
        let Some(&opt) = opt_by_value.get(cur) else {
            continue;
        };
        for req in opt.requires() {
            if let Some(&target) = opt_by_value.get(req.as_str())
                && active.insert(target.value())
            {
                queue.push_back(target.value());
            }
        }
    }
    field
        .option_values()
        .filter(|value| active.contains(value))
        .collect()
}

/// Returns option values pulled in transitively via `requires` that were not
/// directly present in `selected`, in field declaration order.
pub fn extra_required_options<'a>(field: &'a Field, selected: &[&str]) -> Vec<&'a str> {
    if !field.has_requires() {
        return Vec::new();
    }
    let direct: HashSet<&str> = selected.iter().copied().collect();
    expand_multi_select_requires(field, selected)
        .into_iter()
        .filter(|value| !direct.contains(value))
        .collect()
}

/// Applies inline `?key=value`, `?key+=value`, and `?key-=value` operations
/// against `config` and `saved` answers.
///
/// For `+=` and `-=`:
/// - On first install (`!has_existing_record`) or when a previously saved
///   answer for `key` was completely rejected by the new schema
///   (`rejected_saved_keys`), starts from an empty selection (never from
///   `defaultConfig` or "all options").
/// - On re-add (`has_existing_record` and not in `rejected_saved_keys`), starts
///   from `saved[key]` if present, else `config.default_answer(key)`, else all
///   options for small optional fields (`<= LARGE_MULTI_SELECT_THRESHOLD`).
///   Required or large (`> LARGE_MULTI_SELECT_THRESHOLD`) fields without a
///   saved answer or default are refused with an actionable `?key=<items>`
///   error rather than guessing from delivered files.
/// - On `-=`, any removed option still transitively required by a kept option
///   remains active and produces an explanatory note in [`AppliedInlineConfig::notes`].
pub fn apply_inline_config(
    config: &SourceConfig,
    inline: &InlineConfig,
    saved: &Answers,
    has_existing_record: bool,
    rejected_saved_keys: &BTreeSet<String>,
) -> Result<AppliedInlineConfig, LpmError> {
    let Some(fields) = config.fields.as_ref() else {
        if inline.values().any(|entry| entry.op != ConfigOp::Set) {
            return Err(LpmError::SourcePackage(
                "operators '+=' and '-=' require a declared multiSelect field in configSchema"
                    .to_string(),
            ));
        }
        let answers = inline
            .iter()
            .map(|(k, v)| (k.clone(), v.value.clone()))
            .collect();
        return Ok(AppliedInlineConfig {
            answers,
            notes: Vec::new(),
        });
    };

    if inline.keys().any(|key| !fields.contains_key(key)) {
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

    let mut answers = Answers::new();
    let mut notes = Vec::new();

    for (key, entry) in inline {
        let field = &fields[key];
        match entry.op {
            ConfigOp::Set => {
                let canonical = canonical_answer(key, field, &entry.value)?;
                answers.insert(key.clone(), canonical);
            }
            ConfigOp::Add | ConfigOp::Remove => {
                if !field.is_multi_select() {
                    return Err(LpmError::SourcePackage(format!(
                        "configuration '{key}' only supports '=' because it is not a multiSelect field"
                    )));
                }
                let op_label = if entry.op == ConfigOp::Add {
                    "+="
                } else {
                    "-="
                };
                if entry.value.trim().is_empty() {
                    return Err(LpmError::SourcePackage(format!(
                        "configuration '{key}' requires at least one option after '{op_label}'"
                    )));
                }
                let operand: Vec<&str> = entry.value.split(',').map(str::trim).collect();
                if operand
                    .iter()
                    .any(|item| item.is_empty() || !field.has_option(item))
                {
                    return Err(LpmError::SourcePackage(format!(
                        "configuration '{key}' accepts only: {}",
                        field.option_values().collect::<Vec<_>>().join(", ")
                    )));
                }

                let mut base: Vec<String> = if let Some(saved_val) = saved.get(key) {
                    saved_val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                } else if has_existing_record && !rejected_saved_keys.contains(key) {
                    if let Some(default_val) = config.default_answer(key) {
                        default_val
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    } else if !field.required && field.options.len() <= LARGE_MULTI_SELECT_THRESHOLD
                    {
                        field.option_values().map(str::to_string).collect()
                    } else {
                        return Err(LpmError::SourcePackage(format!(
                            "cannot apply '{op_label}' to '{key}' on an existing install without a saved selection; \
                             pass '?{key}=<items>' once to record your selection or run interactively without '?{key}{op_label}...'"
                        )));
                    }
                } else {
                    Vec::new()
                };

                match entry.op {
                    ConfigOp::Add => {
                        for item in operand {
                            if !base.iter().any(|existing| existing == item) {
                                base.push(item.to_string());
                            }
                        }
                    }
                    ConfigOp::Remove => {
                        let to_remove: HashSet<&str> = operand.iter().copied().collect();
                        base.retain(|existing| !to_remove.contains(existing.as_str()));

                        let kept_refs: Vec<&str> = base.iter().map(String::as_str).collect();
                        let kept_closure: HashSet<&str> =
                            expand_multi_select_requires(field, &kept_refs)
                                .into_iter()
                                .collect();
                        let protected_removed: Vec<&str> = {
                            let mut seen_rm = HashSet::new();
                            operand
                                .iter()
                                .copied()
                                .filter(|&r| seen_rm.insert(r) && kept_closure.contains(r))
                                .collect()
                        };
                        if !protected_removed.is_empty() {
                            // Build reverse adjacency (`req -> dependents`) once in O(V + E),
                            // then run one reverse BFS per protected removed option.
                            let opt_count = field.options.len();
                            let opt_index: HashMap<&str, usize> = field
                                .options
                                .iter()
                                .enumerate()
                                .map(|(idx, opt)| (opt.value(), idx))
                                .collect();
                            let mut required_by: Vec<Vec<usize>> = vec![Vec::new(); opt_count];
                            for (idx, opt) in field.options.iter().enumerate() {
                                for req in opt.requires() {
                                    if let Some(&req_idx) = opt_index.get(req.as_str()) {
                                        required_by[req_idx].push(idx);
                                    }
                                }
                            }
                            let mut kept_order: Vec<Option<usize>> = vec![None; opt_count];
                            for (pos, &kept_opt) in kept_refs.iter().enumerate() {
                                if let Some(&idx) = opt_index.get(kept_opt) {
                                    kept_order[idx] = Some(pos);
                                }
                            }
                            let mut visited = vec![0u32; opt_count];
                            let mut visit_epoch = 0u32;
                            let mut queue = VecDeque::new();
                            for removed in protected_removed {
                                let Some(&start_idx) = opt_index.get(removed) else {
                                    continue;
                                };
                                visit_epoch += 1;
                                visited[start_idx] = visit_epoch;
                                queue.clear();
                                queue.push_back(start_idx);
                                let mut requirer_positions: Vec<usize> = Vec::new();
                                while let Some(cur) = queue.pop_front() {
                                    for &dep_idx in &required_by[cur] {
                                        if visited[dep_idx] == visit_epoch {
                                            continue;
                                        }
                                        visited[dep_idx] = visit_epoch;
                                        if let Some(pos) = kept_order[dep_idx] {
                                            requirer_positions.push(pos);
                                        }
                                        queue.push_back(dep_idx);
                                    }
                                }
                                requirer_positions.sort_unstable();
                                let requirers: Vec<&str> = requirer_positions
                                    .into_iter()
                                    .map(|pos| kept_refs[pos])
                                    .collect();
                                if !requirers.is_empty() {
                                    notes.push(format!(
                                        "Kept '{removed}' in '{key}' because it is required by: {}",
                                        requirers.join(", ")
                                    ));
                                }
                            }
                        }
                    }
                    ConfigOp::Set => unreachable!(),
                }

                let joined = base.join(",");
                let canonical = canonical_answer(key, field, &joined)?;
                answers.insert(key.clone(), canonical);
            }
        }
    }

    Ok(AppliedInlineConfig { answers, notes })
}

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
        "configuration '{key}' names files and code lpm add writes, so it takes {}",
        crate::template::TEMPLATE_VALUE_RULE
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
            _ => {
                // For a multiSelect field whose schema dropped some saved options,
                // retain any still-valid options (that also satisfy template rules)
                // while still reporting the field.
                if field.is_multi_select() && !value.is_empty() {
                    let retained: Vec<&str> = value
                        .split(',')
                        .map(str::trim)
                        .filter(|item| !item.is_empty() && field.has_option(item))
                        .collect();
                    if !retained.is_empty() {
                        let joined = retained.join(",");
                        if !template_fields.contains(key.as_str())
                            || crate::is_template_value(&joined)
                        {
                            usable.insert(key.clone(), joined);
                        }
                    }
                }
                rejected.push(key.clone());
            }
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
/// boolean's `false` or a single-select's only option. A required or large
/// (`> LARGE_MULTI_SELECT_THRESHOLD` options) multi-select with no saved
/// answer or default is an error instead of silently selecting every option;
/// smaller non-required multi-selects keep the legacy all-options behavior.
pub fn resolve_unattended(
    config: &SourceConfig,
    answers: &mut Answers,
    saved: &Answers,
) -> Result<(), LpmError> {
    resolve_unattended_with_state(config, answers, saved, false)
}

/// Like [`resolve_unattended`], tailoring the non-interactive error hint when
/// `has_existing_record` is true (directing users to `?key=<items>` instead of
/// `?key+=<item>`).
pub fn resolve_unattended_with_state(
    config: &SourceConfig,
    answers: &mut Answers,
    saved: &Answers,
    has_existing_record: bool,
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
            FieldKind::Select
                if !field.multi_select && field.required && field.options.len() == 1 =>
            {
                Some(field.options[0].value().to_string())
            }
            _ => None,
        };
        let Some(value) = config
            .default_answer(key)
            .map(|value| value.into_owned())
            .or_else(fallback)
        else {
            if field.is_multi_select() {
                if field.required || field.options.len() > LARGE_MULTI_SELECT_THRESHOLD {
                    let hint = if has_existing_record {
                        format!("pass '?{key}=<items>' to record your selection")
                    } else {
                        format!("pass '?{key}+=<item>' (or '?{key}=<item>')")
                    };
                    return Err(LpmError::SourcePackage(format!(
                        "configuration '{key}' requires a selection in non-interactive mode; \
                         {hint} or run interactively"
                    )));
                }
                continue;
            }
            if field.required {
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
/// single select or a string matches nothing. For `multiSelect` fields whose
/// options declare `requires`, selecting an option activates its transitive
/// `requires` closure for conditions and dependencies alike.
pub struct Selection<'a> {
    config: &'a SourceConfig,
    answers: &'a Answers,
    expanded_multi: HashMap<&'a str, (Vec<&'a str>, HashSet<&'a str>)>,
}

impl<'a> Selection<'a> {
    pub fn new(config: &'a SourceConfig, answers: &'a Answers) -> Self {
        let mut expanded_multi = HashMap::new();
        for (key, field) in config.fields() {
            if !field.is_multi_select() || !field.has_requires() {
                continue;
            }
            if let Some(answer) = answers.get(key) {
                let selected: Vec<&str> = answer
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .collect();
                let ordered = expand_multi_select_requires(field, &selected);
                let set: HashSet<&'a str> = ordered.iter().copied().collect();
                expanded_multi.insert(key, (ordered, set));
            }
        }
        Self {
            config,
            answers,
            expanded_multi,
        }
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
                    if let Some((_, expanded_set)) = self.expanded_multi.get(key) {
                        expanded_set.contains(expected)
                    } else {
                        !answer.is_empty() && answer.split(',').any(|value| value == expected)
                    }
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
            (FieldKind::Select, Some(answer)) if field.multi_select => {
                if let Some((expanded, _)) = self.expanded_multi.get(key) {
                    expanded.clone()
                } else {
                    answer
                        .split(',')
                        .filter(|value| !value.is_empty())
                        .collect()
                }
            }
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
    fn unattended_required_or_large_multi_select_without_saved_or_default_fails_with_actionable_error()
     {
        let required_cfg = config(json!({"configSchema": {
            "parts": {"type": "select", "multiSelect": true, "options": ["a", "b"], "required": true}
        }}));
        let err =
            resolve_unattended(&required_cfg, &mut Answers::new(), &Answers::new()).unwrap_err();
        assert!(err.to_string().contains("?parts+=<item>"), "{err}");

        let large_opts: Vec<String> = (0..11).map(|i| format!("c{i}")).collect();
        let large_cfg = config(json!({"configSchema": {
            "components": {"type": "select", "multiSelect": true, "options": large_opts}
        }}));
        let err = resolve_unattended(&large_cfg, &mut Answers::new(), &Answers::new()).unwrap_err();
        assert!(err.to_string().contains("?components+=<item>"), "{err}");

        // Legacy small non-required multi-select without default keeps selecting every option.
        let small_opts: Vec<String> = (0..10).map(|i| format!("c{i}")).collect();
        let small_cfg = config(json!({"configSchema": {
            "components": {"type": "select", "multiSelect": true, "options": small_opts}
        }}));
        let mut resolved = Answers::new();
        resolve_unattended(&small_cfg, &mut resolved, &Answers::new()).unwrap();
        assert!(resolved.is_empty());
        assert_eq!(
            Selection::new(&small_cfg, &resolved)
                .values("components")
                .len(),
            10
        );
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

    #[test]
    fn expand_multi_select_requires_computes_transitive_closure_in_declaration_order_and_breaks_cycles()
     {
        let cfg = config(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": [
                        "button",
                        "checkbox",
                        {"value": "table", "requires": ["button"]},
                        {"value": "data-table", "requires": ["table", "checkbox"]},
                        {"value": "cycle-a", "requires": ["cycle-b"]},
                        {"value": "cycle-b", "requires": ["cycle-a"]}
                    ]
                }
            }
        }));
        let field = cfg.field("components").unwrap();

        assert_eq!(
            expand_multi_select_requires(field, &["data-table"]),
            ["button", "checkbox", "table", "data-table"]
        );
        assert_eq!(
            extra_required_options(field, &["data-table"]),
            ["button", "checkbox", "table"]
        );
        assert_eq!(
            expand_multi_select_requires(field, &["cycle-a"]),
            ["cycle-a", "cycle-b"]
        );
    }

    #[test]
    fn selection_conditions_and_dependencies_activate_transitive_requires_closure() {
        let cfg = config(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": [
                        "button",
                        {"value": "dialog", "requires": ["button"]},
                        "chart"
                    ]
                }
            },
            "dependencies": {
                "components": {
                    "button": ["clsx@^2"],
                    "dialog": ["@radix-ui/react-dialog@^1"],
                    "chart": ["recharts@^2"]
                }
            }
        }));
        let given = answers(&[("components", "dialog")]);
        let selection = Selection::new(&cfg, &given);

        assert!(selection.matches(&condition(json!({"components": "button"}))));
        assert!(selection.matches(&condition(json!({"components": "dialog"}))));
        assert!(!selection.matches(&condition(json!({"components": "chart"}))));
        assert_eq!(selection.values("components"), ["button", "dialog"]);
        let deps: Vec<&str> = selection
            .dependencies(|_| false)
            .into_iter()
            .map(|d| d.spec)
            .collect();
        assert_eq!(deps, ["clsx@^2", "@radix-ui/react-dialog@^1"]);
    }

    #[test]
    fn apply_inline_config_add_starts_empty_on_first_install_and_merges_on_readd() {
        let cfg = config(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": ["button", "dialog", "chart"],
                    "default": "button,dialog"
                }
            }
        }));

        let mut add_chart = InlineConfig::new();
        add_chart.insert(
            "components".to_string(),
            InlineAnswer {
                op: ConfigOp::Add,
                value: "chart".to_string(),
            },
        );

        // First install (`has_existing_record = false`): starts from empty, never defaultConfig or all.
        let no_rejected = BTreeSet::new();
        let first =
            apply_inline_config(&cfg, &add_chart, &Answers::new(), false, &no_rejected).unwrap();
        assert_eq!(first.answers["components"], "chart");
        assert!(first.notes.is_empty());

        // Re-add with saved answer: merges onto saved.
        let merged = apply_inline_config(
            &cfg,
            &add_chart,
            &answers(&[("components", "button")]),
            true,
            &no_rejected,
        )
        .unwrap();
        assert_eq!(merged.answers["components"], "button,chart");

        // Re-add without explicit saved answer (installed via defaultConfig): merges onto defaultConfig.
        let merged_default =
            apply_inline_config(&cfg, &add_chart, &Answers::new(), true, &no_rejected).unwrap();
        assert_eq!(merged_default.answers["components"], "button,dialog,chart");

        // Re-add when saved answer was completely rejected on upgrade: starts empty, not defaultConfig.
        let rejected = BTreeSet::from(["components".to_string()]);
        let after_reject =
            apply_inline_config(&cfg, &add_chart, &Answers::new(), true, &rejected).unwrap();
        assert_eq!(after_reject.answers["components"], "chart");
    }

    #[test]
    fn apply_inline_config_refuses_unsaved_large_readd_and_retains_partial_saved_multiselect() {
        let opts: Vec<String> = (1..=12).map(|i| format!("o{i}")).collect();
        let cfg = config(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": opts
                }
            }
        }));
        let no_rejected = BTreeSet::new();

        // Existing install with no saved selection for a large field refuses both `--yes` and `+=` with an explicit `?key=<items>` hint.
        let err = resolve_unattended_with_state(&cfg, &mut Answers::new(), &Answers::new(), true)
            .unwrap_err();
        assert!(err.to_string().contains("?components=<items>"), "{err}");

        let mut add_o3 = InlineConfig::new();
        add_o3.insert(
            "components".to_string(),
            InlineAnswer {
                op: ConfigOp::Add,
                value: "o3".to_string(),
            },
        );
        let add_err =
            apply_inline_config(&cfg, &add_o3, &Answers::new(), true, &no_rejected).unwrap_err();
        assert!(
            add_err.to_string().contains("?components=<items>"),
            "{add_err}"
        );

        // Explicit `=` works cleanly to record the user's selection.
        let mut set_o3 = InlineConfig::new();
        set_o3.insert(
            "components".to_string(),
            InlineAnswer {
                op: ConfigOp::Set,
                value: "o3".to_string(),
            },
        );
        let set_out =
            apply_inline_config(&cfg, &set_o3, &Answers::new(), true, &no_rejected).unwrap();
        assert_eq!(set_out.answers["components"], "o3");

        // Required small (<= 10 options) field without saved selection also refuses `--yes` and `+=` on re-add.
        let req_small = config(json!({
            "configSchema": {
                "parts": {
                    "type": "select",
                    "multiSelect": true,
                    "required": true,
                    "options": ["a", "b", "c"]
                }
            }
        }));
        let req_err =
            resolve_unattended_with_state(&req_small, &mut Answers::new(), &Answers::new(), true)
                .unwrap_err();
        assert!(req_err.to_string().contains("?parts=<items>"), "{req_err}");
        let mut add_a = InlineConfig::new();
        add_a.insert(
            "parts".to_string(),
            InlineAnswer {
                op: ConfigOp::Add,
                value: "a".to_string(),
            },
        );
        let req_add_err =
            apply_inline_config(&req_small, &add_a, &Answers::new(), true, &no_rejected)
                .unwrap_err();
        assert!(
            req_add_err.to_string().contains("?parts=<items>"),
            "{req_add_err}"
        );

        // Partial schema drop retains still-valid saved options while still reporting rejection.
        let (usable, rejected) = usable_saved_answers(
            &cfg,
            &answers(&[("components", "o1,o2,removed-in-v2")]),
            &BTreeSet::new(),
        );
        assert_eq!(usable["components"], "o1,o2");
        assert_eq!(rejected, ["components"]);

        // Template-backed multiSelect does not retain an invalid template value when filtering options.
        let (usable_tpl, rejected_tpl) = usable_saved_answers(
            &cfg,
            &answers(&[("components", "o1,o2,removed-in-v2")]),
            &BTreeSet::from(["components"]),
        );
        assert!(usable_tpl.is_empty());
        assert_eq!(rejected_tpl, ["components"]);
    }

    #[test]
    fn apply_inline_config_remove_handles_one_thousand_option_chain_quickly() {
        let mut opts = Vec::with_capacity(1_000);
        opts.push(json!({"value": "o0"}));
        for i in 1..1_000 {
            opts.push(json!({"value": format!("o{i}"), "requires": [format!("o{}", i - 1)]}));
        }
        let cfg = config(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": opts
                }
            }
        }));
        let saved_all: String = (0..1_000)
            .map(|i| format!("o{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let remove_first_500: String = (0..500)
            .map(|i| format!("o{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut rm = InlineConfig::new();
        rm.insert(
            "components".to_string(),
            InlineAnswer {
                op: ConfigOp::Remove,
                value: remove_first_500,
            },
        );
        let start = std::time::Instant::now();
        let out = apply_inline_config(
            &cfg,
            &rm,
            &answers(&[("components", &saved_all)]),
            true,
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(out.notes.len(), 500);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn apply_inline_config_remove_prunes_unrequired_and_protects_reverse_dependencies() {
        let cfg = config(json!({
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": [
                        "button",
                        "checkbox",
                        {"value": "table", "requires": ["button"]},
                        {"value": "data-table", "requires": ["table", "checkbox"]},
                        "chart"
                    ]
                }
            }
        }));
        let saved = answers(&[("components", "data-table,chart,button")]);

        // Removing `button` while `data-table` is kept notes reverse-dependency protection.
        let mut rm_button = InlineConfig::new();
        rm_button.insert(
            "components".to_string(),
            InlineAnswer {
                op: ConfigOp::Remove,
                value: "button".to_string(),
            },
        );
        let kept_result =
            apply_inline_config(&cfg, &rm_button, &saved, true, &BTreeSet::new()).unwrap();
        assert_eq!(kept_result.answers["components"], "data-table,chart");
        assert_eq!(
            kept_result.notes,
            ["Kept 'button' in 'components' because it is required by: data-table"]
        );
        // `button` stays active in Selection via `data-table`.
        assert!(
            Selection::new(&cfg, &kept_result.answers)
                .values("components")
                .contains(&"button")
        );

        // Removing `data-table` from `data-table,chart` leaves only `chart`, pruning `table`, `checkbox`, `button`.
        let mut rm_dt = InlineConfig::new();
        rm_dt.insert(
            "components".to_string(),
            InlineAnswer {
                op: ConfigOp::Remove,
                value: "data-table".to_string(),
            },
        );
        let pruned =
            apply_inline_config(&cfg, &rm_dt, &kept_result.answers, true, &BTreeSet::new())
                .unwrap();
        assert_eq!(pruned.answers["components"], "chart");
        assert!(pruned.notes.is_empty());
        assert_eq!(
            Selection::new(&cfg, &pruned.answers).values("components"),
            ["chart"]
        );
    }

    #[test]
    fn apply_inline_config_rejects_add_and_remove_on_non_multiselect_or_empty_operands() {
        let cfg = sample();
        for (key, op, value, expected) in [
            ("dates", ConfigOp::Add, "intl", "not a multiSelect field"),
            ("tests", ConfigOp::Remove, "true", "not a multiSelect field"),
            (
                "parts",
                ConfigOp::Add,
                "",
                "requires at least one option after '+='",
            ),
            (
                "parts",
                ConfigOp::Remove,
                "  ",
                "requires at least one option after '-='",
            ),
            ("parts", ConfigOp::Add, "unknown", "accepts only: cn, slug"),
        ] {
            let mut inline = InlineConfig::new();
            inline.insert(
                key.to_string(),
                InlineAnswer {
                    op,
                    value: value.to_string(),
                },
            );
            let err = apply_inline_config(&cfg, &inline, &Answers::new(), false, &BTreeSet::new())
                .unwrap_err()
                .to_string();
            assert!(err.contains(expected), "{key} {op:?} {value}: {err}");
        }
    }
}
