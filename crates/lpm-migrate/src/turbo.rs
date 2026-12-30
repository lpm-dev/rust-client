//! Translation from Turborepo's `turbo.json` (`tasks` or legacy `pipeline`)
//! into LPM's `lpm.json` task definitions.

use lpm_common::{BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, read_text_file_capped_nofollow};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const LPM_JSON_SCHEMA_URL: &str = "https://cli.lpm.dev/schemas/lpm.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurboLpmJsonWrite {
    pub path: PathBuf,
    pub tasks_added: Vec<String>,
    pub rendered_json: String,
}

#[derive(Debug, Default)]
pub struct TurboMigrationPlan {
    pub files_to_write: Vec<TurboLpmJsonWrite>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

impl TurboMigrationPlan {
    pub fn has_entries(&self) -> bool {
        !self.files_to_write.is_empty()
    }

    pub fn has_blocking_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    pub fn task_count(&self) -> usize {
        self.files_to_write
            .iter()
            .map(|write| write.tasks_added.len())
            .sum()
    }
}

const MAX_PACKAGE_LEVEL_TURBO_OVERRIDE_ENTRIES: usize = 10_000;

/// Build a translation plan from `<project_dir>/turbo.json` into root and/or
/// member `lpm.json` files without mutating disk.
pub fn build_plan(
    project_dir: &Path,
    workspace_members: &[(String, PathBuf)],
) -> TurboMigrationPlan {
    let mut plan = TurboMigrationPlan::default();
    let turbo_path = project_dir.join("turbo.json");
    let turbo_jsonc_path = project_dir.join("turbo.jsonc");

    let mut members_with_own_turbo: BTreeMap<PathBuf, String> = BTreeMap::new();
    for (member_name, member_dir) in workspace_members {
        if member_dir.join("turbo.json").exists() || member_dir.join("turbo.jsonc").exists() {
            members_with_own_turbo
                .entry(member_dir.clone())
                .or_insert_with(|| member_name.clone());
        }
    }

    let raw = match read_text_file_capped_nofollow(&turbo_path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => {
            if turbo_jsonc_path.exists() {
                plan.warnings.push(
                    "found both `turbo.json` and `turbo.jsonc`; migrated `turbo.json` only"
                        .to_string(),
                );
            }
            content
        }
        Err(BoundedReadError::NotFound { .. }) => {
            if turbo_jsonc_path.exists() {
                plan.warnings.push(
                    "found `turbo.jsonc`, which is not migrated automatically; rename or translate it to `lpm.json` manually"
                        .to_string(),
                );
            }
            return plan;
        }
        Err(err) => {
            plan.errors
                .push(format!("failed to read {}: {err}", turbo_path.display()));
            return plan;
        }
    };

    let stripped = strip_jsonc(&raw);
    let parsed: Value = match serde_json::from_str(&stripped) {
        Ok(val) => val,
        Err(err) => {
            plan.errors
                .push(format!("failed to parse {}: {err}", turbo_path.display()));
            return plan;
        }
    };

    let Some(root_obj) = parsed.as_object() else {
        plan.errors
            .push("turbo.json root value must be a JSON object".to_string());
        return plan;
    };

    if root_obj.contains_key("tasks") && root_obj.contains_key("pipeline") {
        plan.errors.push(
            "turbo.json defines both `tasks` and legacy `pipeline`; consolidate into one before migrating"
                .to_string(),
        );
        return plan;
    }

    for unsupported in [
        "globalDotEnv",
        "globalPassThroughEnv",
        "remoteCache",
        "concurrency",
        "daemon",
        "ui",
        "envMode",
        "extends",
        "dangerouslyDisablePackageManagerCheck",
    ] {
        if root_obj.contains_key(unsupported) {
            plan.warnings.push(format!(
                "turbo.json top-level key `{unsupported}` has no direct `lpm.json` task equivalent and was skipped"
            ));
        }
    }

    let mut has_global_dependencies = false;
    if let Some(val) = root_obj.get("globalDependencies") {
        match val.as_array() {
            Some(items) => {
                for item in items {
                    if !item.is_string() {
                        plan.errors.push(
                            "turbo.json `globalDependencies` entries must be strings".to_string(),
                        );
                    }
                }
                if !items.is_empty() {
                    has_global_dependencies = true;
                    plan.warnings.push(
                        "turbo.json top-level key `globalDependencies` cannot be represented in per-package `lpm.json` `inputs`; disabled caching on migrated tasks to avoid stale cache hits"
                            .to_string(),
                    );
                }
            }
            None => {
                plan.errors.push(
                    "turbo.json `globalDependencies` must be an array of strings".to_string(),
                );
            }
        }
    }

    let mut global_env: Vec<String> = Vec::new();
    let mut global_env_incomplete = root_obj.contains_key("globalDotEnv");
    let mut has_unsafe_global_env = false;
    if let Some(val) = root_obj.get("globalEnv") {
        match val.as_array() {
            Some(items) => {
                let collected = collect_env_names(
                    items,
                    "globalEnv",
                    &mut global_env,
                    &mut plan.warnings,
                    &mut plan.errors,
                );
                if collected.incomplete {
                    global_env_incomplete = true;
                }
                if collected.saw_turbo_extends {
                    has_unsafe_global_env = true;
                }
            }
            None => {
                plan.errors
                    .push("turbo.json `globalEnv` must be an array of strings".to_string());
            }
        }
    }

    let Some(tasks_val) = root_obj.get("tasks").or_else(|| root_obj.get("pipeline")) else {
        return plan;
    };

    let Some(tasks_obj) = tasks_val.as_object() else {
        plan.errors
            .push("turbo.json `tasks`/`pipeline` must be a JSON object".to_string());
        return plan;
    };

    // Map member name -> Some(path) if unique, None if duplicated across members.
    let mut member_map: HashMap<&str, Option<&PathBuf>> = HashMap::new();
    for (name, path) in workspace_members {
        member_map
            .entry(name.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(path));
    }

    // Target directory -> sorted map of task_name -> translated TaskConfig JSON.
    let mut per_dir_tasks: BTreeMap<PathBuf, BTreeMap<String, Value>> = BTreeMap::new();

    let mut sorted_keys: Vec<&String> = tasks_obj.keys().collect();
    sorted_keys.sort();

    let global_ctx = TurboGlobalContext {
        global_env: &global_env,
        global_env_incomplete,
        has_global_dependencies,
        has_unsafe_global_env,
    };

    for raw_key in sorted_keys {
        let task_val = &tasks_obj[raw_key];
        let Some(task_obj) = task_val.as_object() else {
            plan.errors
                .push(format!("turbo.json task `{raw_key}` must be a JSON object"));
            continue;
        };

        let (target_dir, task_name, is_member_override) = if let Some((scope, name)) =
            raw_key.split_once('#')
        {
            if name.is_empty() {
                plan.errors.push(format!(
                    "turbo.json task `{raw_key}` has an empty task name"
                ));
                continue;
            }
            if scope == "//" {
                if !workspace_members.is_empty() {
                    plan.warnings.push(format!(
                            "turbo.json root-only task `{raw_key}` has no root-only equivalent in `lpm.json` (root tasks inherit into workspace members) and was skipped"
                        ));
                    continue;
                }
                (project_dir.to_path_buf(), name.to_string(), false)
            } else {
                match member_map.get(scope) {
                    Some(Some(member_dir)) => ((*member_dir).clone(), name.to_string(), true),
                    Some(None) => {
                        plan.warnings.push(format!(
                                "turbo.json task `{raw_key}` targets ambiguous duplicate workspace member name `{scope}`; skipped"
                            ));
                        continue;
                    }
                    None => {
                        plan.warnings.push(format!(
                                "turbo.json task `{raw_key}` targets workspace member `{scope}`, which was not found; skipped"
                            ));
                        continue;
                    }
                }
            }
        } else {
            (project_dir.to_path_buf(), raw_key.clone(), false)
        };

        let Some(translated) = translate_task(
            raw_key,
            task_obj,
            is_member_override,
            &global_ctx,
            &mut plan.warnings,
            &mut plan.errors,
        ) else {
            continue;
        };

        let entry = per_dir_tasks.entry(target_dir).or_default();
        if let Some(prev) = entry.get(&task_name) {
            if prev != &translated {
                plan.errors.push(format!(
                    "turbo.json defines conflicting definitions for task `{task_name}` (via `{raw_key}`)"
                ));
            }
        } else {
            entry.insert(task_name, translated);
        }
    }

    if plan.has_blocking_errors() {
        return plan;
    }

    // Any workspace member that defines its own package-level `turbo.json` or
    // `turbo.jsonc` may disable caching or exclude private outputs; force
    // caching off on BOTH inherited root cached tasks AND any root `member#task`
    // entries targeting that member so private outputs never enter the cache.
    let root_cached_names: Vec<String> = per_dir_tasks
        .get(project_dir)
        .map(|root_tasks| {
            root_tasks
                .iter()
                .filter_map(|(name, val)| {
                    val.get("cache")
                        .and_then(Value::as_bool)
                        .filter(|&c| c)
                        .map(|_| name.clone())
                })
                .collect()
        })
        .unwrap_or_default();

    if !members_with_own_turbo.is_empty() {
        let expansion_count = members_with_own_turbo
            .len()
            .saturating_mul(root_cached_names.len());
        if expansion_count > MAX_PACKAGE_LEVEL_TURBO_OVERRIDE_ENTRIES {
            plan.errors.push(format!(
                "package-level Turbo safeguard expansion ({} members x {} cached root tasks = {} entries) exceeds limit of {MAX_PACKAGE_LEVEL_TURBO_OVERRIDE_ENTRIES}; migrate package-level `turbo.json` files manually",
                members_with_own_turbo.len(),
                root_cached_names.len(),
                expansion_count
            ));
            return plan;
        }
        let disabled_override = || {
            serde_json::json!({
                "cache": false,
                "outputs": [],
                "inputs": [],
                "cacheEnv": null
            })
        };
        for (member_dir, member_name) in &members_with_own_turbo {
            let mut disabled_any = false;
            if let Some(member_tasks) = per_dir_tasks.get_mut(member_dir) {
                for task_val in member_tasks.values_mut() {
                    if let Some(obj) = task_val.as_object_mut()
                        && obj.get("cache").and_then(Value::as_bool) != Some(false)
                    {
                        obj.insert("cache".to_string(), Value::Bool(false));
                        obj.insert("outputs".to_string(), Value::Array(Vec::new()));
                        obj.insert("inputs".to_string(), Value::Array(Vec::new()));
                        obj.insert("cacheEnv".to_string(), Value::Null);
                        disabled_any = true;
                    }
                }
            }
            if !root_cached_names.is_empty() {
                let entry = per_dir_tasks.entry(member_dir.clone()).or_default();
                for task_name in &root_cached_names {
                    entry.entry(task_name.clone()).or_insert_with(|| {
                        disabled_any = true;
                        disabled_override()
                    });
                }
            }
            if disabled_any {
                plan.warnings.push(format!(
                    "workspace member `{member_name}` defines its own `turbo.json`/`turbo.jsonc`; disabled caching on migrated tasks for that member until its package-level Turbo config is migrated manually"
                ));
            } else {
                plan.warnings.push(format!(
                    "workspace member `{member_name}` defines its own `turbo.json`/`turbo.jsonc`; package-level Turbo configs are not migrated automatically"
                ));
            }
        }
    }

    for (dir, tasks) in per_dir_tasks {
        if tasks.is_empty() {
            continue;
        }
        let target_path = dir.join("lpm.json");
        let (mut doc, existed) =
            match read_text_file_capped_nofollow(&target_path, CONFIG_FILE_SIZE_CAP_BYTES) {
                Ok(existing) => {
                    let parsed: Value =
                        match serde_json::from_str(lpm_common::strip_utf8_bom_str(&existing)) {
                            Ok(v) => v,
                            Err(err) => {
                                plan.errors.push(format!(
                                    "existing {} is not valid JSON and cannot be merged: {err}",
                                    target_path.display()
                                ));
                                continue;
                            }
                        };
                    match parsed.as_object() {
                        Some(obj) => (obj.clone(), true),
                        None => {
                            plan.errors.push(format!(
                                "existing {} must be a JSON object",
                                target_path.display()
                            ));
                            continue;
                        }
                    }
                }
                Err(BoundedReadError::NotFound { .. }) => {
                    let mut fresh = Map::new();
                    fresh.insert(
                        "$schema".to_string(),
                        Value::String(LPM_JSON_SCHEMA_URL.to_string()),
                    );
                    (fresh, false)
                }
                Err(err) => {
                    plan.errors.push(format!(
                        "failed to read existing {}: {err}",
                        target_path.display()
                    ));
                    continue;
                }
            };

        let existing_tasks = match doc.get("tasks") {
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                plan.errors.push(format!(
                    "existing {} has a non-object `tasks` field",
                    target_path.display()
                ));
                continue;
            }
            None => Map::new(),
        };

        let mut merged_tasks = existing_tasks;
        let mut tasks_added = Vec::new();
        let member_has_own_turbo = members_with_own_turbo.contains_key(&dir);

        for (task_name, task_val) in tasks {
            if let Some(existing_val) = merged_tasks.get(&task_name) {
                let existing_disables_cache =
                    existing_val.get("cache").and_then(Value::as_bool) == Some(false);
                if member_has_own_turbo
                    && !existing_disables_cache
                    && root_cached_names.iter().any(|n| n == &task_name)
                {
                    plan.errors.push(format!(
                        "{} already defines `tasks.{task_name}` without `\"cache\": false` while also having its own `turbo.json`/`turbo.jsonc`; it would inherit root caching unless `\"cache\": false` is set explicitly",
                        target_path.display()
                    ));
                    continue;
                }
                if existing_val != &task_val {
                    plan.warnings.push(format!(
                        "{} already defines `tasks.{task_name}` with different settings; kept existing definition and skipped `turbo.json` translation",
                        target_path.display()
                    ));
                }
            } else {
                merged_tasks.insert(task_name.clone(), task_val);
                tasks_added.push(task_name);
            }
        }

        if tasks_added.is_empty() {
            continue;
        }

        doc.insert("tasks".to_string(), Value::Object(merged_tasks));
        let mut rendered = match serde_json::to_string_pretty(&Value::Object(doc)) {
            Ok(text) => text,
            Err(err) => {
                plan.errors.push(format!(
                    "failed to serialize {}: {err}",
                    target_path.display()
                ));
                continue;
            }
        };
        if !existed || !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        if rendered.len() > CONFIG_FILE_SIZE_CAP_BYTES as usize {
            plan.errors.push(format!(
                "translated {} ({} bytes) exceeds the {}-byte `lpm.json` size limit; reduce `globalEnv` or task count before migrating",
                target_path.display(),
                rendered.len(),
                CONFIG_FILE_SIZE_CAP_BYTES
            ));
            continue;
        }

        plan.files_to_write.push(TurboLpmJsonWrite {
            path: target_path,
            tasks_added,
            rendered_json: rendered,
        });
    }

    plan
}

struct TurboGlobalContext<'a> {
    global_env: &'a [String],
    global_env_incomplete: bool,
    has_global_dependencies: bool,
    has_unsafe_global_env: bool,
}

fn translate_task(
    raw_key: &str,
    task_obj: &Map<String, Value>,
    is_member_override: bool,
    global: &TurboGlobalContext<'_>,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> Option<Value> {
    let global_env = global.global_env;
    let global_env_incomplete = global.global_env_incomplete;
    let has_global_dependencies = global.has_global_dependencies;
    let has_unsafe_global_env = global.has_unsafe_global_env;
    for unsupported in [
        "dotEnv",
        "passThroughEnv",
        "outputLogs",
        "interactive",
        "with",
        "interruptible",
    ] {
        if task_obj.contains_key(unsupported) {
            warnings.push(format!(
                "turbo.json task `{raw_key}` key `{unsupported}` has no `lpm.json` equivalent and was skipped"
            ));
        }
    }

    let mut depends_on: Vec<String> = Vec::new();
    let mut env_vars: Vec<String> = Vec::new();
    let mut task_env_incomplete = task_obj.contains_key("dotEnv");
    let mut saw_unsafe_depends_on = false;

    if let Some(val) = task_obj.get("dependsOn") {
        match val.as_array() {
            Some(items) => {
                for item in items {
                    let Some(dep) = item.as_str() else {
                        errors.push(format!(
                            "turbo.json task `{raw_key}.dependsOn` entries must be strings"
                        ));
                        continue;
                    };
                    if dep == "$TURBO_EXTENDS$" {
                        saw_unsafe_depends_on = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.dependsOn` token `$TURBO_EXTENDS$` is not supported in `lpm.json`; disabled caching on `{raw_key}` to avoid stale cache hits"
                        ));
                        continue;
                    }
                    // Turbo v1 encoded env var cache keys as `$VAR` inside `dependsOn`.
                    if let Some(env_name) = dep.strip_prefix('$')
                        && !dep.starts_with("$TURBO_")
                    {
                        if env_name.starts_with('!') || env_name.contains('*') {
                            task_env_incomplete = true;
                            warnings.push(format!(
                                "turbo.json task `{raw_key}.dependsOn` env pattern `{dep}` uses wildcard/negation syntax unsupported by `lpm.json` `cacheEnv`"
                            ));
                        } else if !env_name.is_empty()
                            && !env_vars.iter().any(|existing| existing == env_name)
                        {
                            env_vars.push(env_name.to_string());
                        }
                        continue;
                    }
                    if dep.contains('#') {
                        saw_unsafe_depends_on = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.dependsOn` cross-package edge `{dep}` is not supported in `lpm.json`; disabled caching on `{raw_key}` to avoid stale cache hits"
                        ));
                        continue;
                    }
                    if !depends_on.iter().any(|existing| existing == dep) {
                        depends_on.push(dep.to_string());
                    }
                }
            }
            None => {
                errors.push(format!(
                    "turbo.json task `{raw_key}.dependsOn` must be an array of strings"
                ));
            }
        }
    }

    let outputs_present = task_obj.contains_key("outputs");
    let mut outputs: Vec<String> = Vec::new();
    let mut saw_unsafe_output = false;
    if let Some(val) = task_obj.get("outputs") {
        match val.as_array() {
            Some(items) => {
                for item in items {
                    let Some(pattern) = item.as_str() else {
                        errors.push(format!(
                            "turbo.json task `{raw_key}.outputs` entries must be strings"
                        ));
                        continue;
                    };
                    if pattern.starts_with('!') {
                        saw_unsafe_output = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.outputs` negated glob `{pattern}` is not supported in `lpm.json`; disabled caching on `{raw_key}` to avoid archiving excluded files"
                        ));
                        continue;
                    }
                    if pattern.contains("$TURBO_") {
                        saw_unsafe_output = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.outputs` token `{pattern}` is not supported in `lpm.json`; disabled caching on `{raw_key}`"
                        ));
                        continue;
                    }
                    if let Err(reason) = lpm_common::validate_project_glob(pattern) {
                        saw_unsafe_output = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.outputs` glob `{pattern}` was skipped ({reason}); disabled caching on `{raw_key}`"
                        ));
                        continue;
                    }
                    if !outputs.iter().any(|existing| existing == pattern) {
                        outputs.push(pattern.to_string());
                    }
                }
            }
            None => {
                errors.push(format!(
                    "turbo.json task `{raw_key}.outputs` must be an array of strings"
                ));
            }
        }
    }

    let mut inputs: Vec<String> = Vec::new();
    let mut saw_unsafe_input = false;
    if let Some(val) = task_obj.get("inputs") {
        match val.as_array() {
            Some(items) => {
                let mut saw_turbo_default = false;
                let mut skipped_negated_input = false;
                let mut custom_inputs = Vec::new();
                for item in items {
                    let Some(pattern) = item.as_str() else {
                        errors.push(format!(
                            "turbo.json task `{raw_key}.inputs` entries must be strings"
                        ));
                        continue;
                    };
                    if pattern == "$TURBO_DEFAULT$" {
                        saw_turbo_default = true;
                        continue;
                    }
                    if pattern.starts_with('!') {
                        skipped_negated_input = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` negated glob `{pattern}` is not supported in `lpm.json` and was skipped"
                        ));
                        continue;
                    }
                    if pattern.contains("$TURBO_") {
                        saw_unsafe_input = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` token `{pattern}` is not supported in `lpm.json`; disabled caching on `{raw_key}` to avoid stale cache hits"
                        ));
                        continue;
                    }
                    // Turbo treats trailing-slash directory patterns (e.g. `src/`)
                    // as recursive; expand to `src/**` so LPM's glob walker hashes
                    // directory contents instead of only the directory entry.
                    let normalized = if pattern.ends_with('/') {
                        format!("{pattern}**")
                    } else {
                        pattern.to_string()
                    };
                    if let Err(reason) = lpm_common::validate_project_glob(&normalized) {
                        saw_unsafe_input = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` glob `{pattern}` was skipped ({reason}); disabled caching on `{raw_key}` to avoid stale cache hits"
                        ));
                        continue;
                    }
                    custom_inputs.push(normalized);
                }
                if saw_turbo_default {
                    if !custom_inputs.is_empty() {
                        saw_unsafe_input = true;
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` combines `$TURBO_DEFAULT$` with extra patterns ({}); disabled caching on `{raw_key}` so edits to extra inputs cannot produce stale cache hits",
                            custom_inputs.join(", ")
                        ));
                    }
                } else if !saw_unsafe_input {
                    // Dropping pure `!` negations while retaining positive `custom_inputs`
                    // strictly over-approximates the cache key (safe, no stale hits).
                    if skipped_negated_input && !custom_inputs.is_empty() {
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` retained positive custom patterns after skipping negated globs"
                        ));
                    }
                    for custom in custom_inputs {
                        if !inputs.iter().any(|existing| existing == &custom) {
                            inputs.push(custom);
                        }
                    }
                }
            }
            None => {
                errors.push(format!(
                    "turbo.json task `{raw_key}.inputs` must be an array of strings"
                ));
            }
        }
    }

    let mut saw_unsafe_task_env = false;
    if let Some(val) = task_obj.get("env") {
        match val.as_array() {
            Some(items) => {
                let collected = collect_env_names(
                    items,
                    &format!("tasks.{raw_key}.env"),
                    &mut env_vars,
                    warnings,
                    errors,
                );
                if collected.incomplete {
                    task_env_incomplete = true;
                }
                if collected.saw_turbo_extends {
                    saw_unsafe_task_env = true;
                }
            }
            None => {
                errors.push(format!(
                    "turbo.json task `{raw_key}.env` must be an array of strings"
                ));
            }
        }
    }

    let persistent = match task_obj.get("persistent") {
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            errors.push(format!(
                "turbo.json task `{raw_key}.persistent` must be a boolean"
            ));
            false
        }
        None => false,
    };

    let explicit_cache = match task_obj.get("cache") {
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            errors.push(format!(
                "turbo.json task `{raw_key}.cache` must be a boolean"
            ));
            None
        }
        None => None,
    };

    let mut out = Map::new();
    if is_member_override || !depends_on.is_empty() {
        out.insert(
            "dependsOn".to_string(),
            Value::Array(depends_on.into_iter().map(Value::String).collect()),
        );
    }

    let cache_enabled = if persistent
        || explicit_cache == Some(false)
        || saw_unsafe_output
        || saw_unsafe_input
        || saw_unsafe_depends_on
        || saw_unsafe_task_env
        || has_global_dependencies
        || has_unsafe_global_env
        || (is_member_override && outputs_present && outputs.is_empty())
    {
        if is_member_override
            && outputs_present
            && outputs.is_empty()
            && explicit_cache == Some(true)
        {
            warnings.push(format!(
                "turbo.json task `{raw_key}` sets `cache: true` with empty `outputs: []`; disabled caching because LPM only caches tasks with declared `outputs`"
            ));
        }
        out.insert("cache".to_string(), Value::Bool(false));
        false
    } else if !outputs.is_empty() {
        out.insert("cache".to_string(), Value::Bool(true));
        true
    } else {
        if explicit_cache == Some(true) {
            warnings.push(format!(
                "turbo.json task `{raw_key}` sets `cache: true` without `outputs`; LPM only caches tasks with declared `outputs`"
            ));
        }
        if is_member_override {
            out.insert("cache".to_string(), Value::Bool(false));
        }
        false
    };

    if is_member_override || (!outputs.is_empty() && !saw_unsafe_output) {
        let emitted_outputs = if saw_unsafe_output {
            Vec::new()
        } else {
            outputs
        };
        out.insert(
            "outputs".to_string(),
            Value::Array(emitted_outputs.into_iter().map(Value::String).collect()),
        );
    }

    if is_member_override || !inputs.is_empty() {
        out.insert(
            "inputs".to_string(),
            Value::Array(inputs.iter().cloned().map(Value::String).collect()),
        );
    }

    if cache_enabled && (!env_vars.is_empty() || !global_env.is_empty()) {
        if global_env_incomplete || task_env_incomplete {
            warnings.push(format!(
                "omitted `cacheEnv` on `{raw_key}` because wildcard/negated or dotEnv variables were skipped; LPM will hash the full task environment to avoid stale cache hits"
            ));
            if is_member_override {
                out.insert("cacheEnv".to_string(), Value::Null);
            }
        } else {
            let mut combined: BTreeSet<String> = BTreeSet::new();
            combined.extend(global_env.iter().cloned());
            combined.extend(env_vars);
            if !combined.is_empty() {
                warnings.push(format!(
                    "turbo.json task `{raw_key}` set explicit `cacheEnv`; note that Turbo's framework-inferred env prefixes (such as `NEXT_PUBLIC_*` or `VITE_*`) are not added automatically"
                ));
                out.insert(
                    "cacheEnv".to_string(),
                    Value::Array(combined.into_iter().map(Value::String).collect()),
                );
            } else if is_member_override {
                out.insert("cacheEnv".to_string(), Value::Null);
            }
        }
    } else if is_member_override {
        // Explicitly clear any inherited root `cacheEnv` so a member override
        // never silently inherits a narrower env allowlist from root.
        out.insert("cacheEnv".to_string(), Value::Null);
    }

    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

struct CollectedEnvNames {
    incomplete: bool,
    saw_turbo_extends: bool,
}

fn collect_env_names(
    items: &[Value],
    field_label: &str,
    dest: &mut Vec<String>,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> CollectedEnvNames {
    let mut incomplete = false;
    let mut saw_turbo_extends = false;
    for item in items {
        let Some(name) = item.as_str() else {
            errors.push(format!(
                "turbo.json `{field_label}` entries must be strings"
            ));
            continue;
        };
        if name == "$TURBO_EXTENDS$" {
            incomplete = true;
            saw_turbo_extends = true;
            warnings.push(format!(
                "turbo.json `{field_label}` token `$TURBO_EXTENDS$` is not supported in `lpm.json`; disabled caching on affected tasks to avoid stale cache hits"
            ));
            continue;
        }
        if name.starts_with('!') || name.contains('*') {
            incomplete = true;
            warnings.push(format!(
                "turbo.json `{field_label}` pattern `{name}` uses wildcard/negation syntax unsupported by `lpm.json` `cacheEnv` and was skipped"
            ));
            continue;
        }
        if name.is_empty() {
            continue;
        }
        if !dest.iter().any(|existing| existing == name) {
            dest.push(name.to_string());
        }
    }
    CollectedEnvNames {
        incomplete,
        saw_turbo_extends,
    }
}

fn strip_jsonc(raw: &str) -> String {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let bytes = text.as_bytes();
    let mut no_comments = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        if in_string {
            let ch = text[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let escaped = text[i..].chars().next().unwrap();
                no_comments.push(escaped);
                i += escaped.len_utf8();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    let nbytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_string = false;
    while j < nbytes.len() {
        if in_string {
            let ch = no_comments[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
            if ch == '\\' && j < nbytes.len() {
                let escaped = no_comments[j..].chars().next().unwrap();
                out.push(escaped);
                j += escaped.len_utf8();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if nbytes[j] == b'"' {
            in_string = true;
            out.push('"');
            j += 1;
            continue;
        }
        if nbytes[j] == b',' {
            let mut lookahead = j + 1;
            while lookahead < nbytes.len() && nbytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < nbytes.len() && matches!(nbytes[lookahead], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        let ch = no_comments[j..].chars().next().unwrap();
        out.push(ch);
        j += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_turbo_v2_tasks_and_workspace_scoped_entries_into_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let web_dir = root.join("apps/web");
        std::fs::create_dir_all(&web_dir).unwrap();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                // Turborepo v2 config
                "globalEnv": ["CI", "NEXT_PUBLIC_*"],
                "tasks": {
                    "build": {
                        "dependsOn": ["^build"],
                        "inputs": ["$TURBO_DEFAULT$", ".env.local"],
                        "outputs": ["dist/**", "!dist/cache/**"],
                        "env": ["API_URL"]
                    },
                    "dev": {
                        "cache": false,
                        "persistent": true
                    },
                    "@acme/web#build": {
                        "dependsOn": ["^build"],
                        "outputs": [".next/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[("@acme/web".to_string(), web_dir.clone())]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        assert_eq!(plan.files_to_write.len(), 2);
        assert_eq!(plan.task_count(), 3);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("!dist/cache/**") && w.contains("negated glob"))
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("NEXT_PUBLIC_*") && w.contains("wildcard"))
        );

        let root_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == root.join("lpm.json"))
            .unwrap();
        let root_json: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        // Negated output globs (`!dist/cache/**`) must disable caching so LPM
        // never archives/restores previously excluded files.
        assert_eq!(root_json["tasks"]["build"]["cache"], Value::Bool(false));
        assert_eq!(
            root_json["tasks"]["build"]["dependsOn"],
            serde_json::json!(["^build"])
        );
        assert!(
            root_json["tasks"]["build"].get("outputs").is_none(),
            "unsafe negated outputs must not be emitted on root task: {root_json:#}"
        );
        assert!(
            root_json["tasks"]["build"].get("cacheEnv").is_none(),
            "cacheEnv must be omitted when a wildcard env pattern was skipped: {root_json:#}"
        );
        assert!(
            root_json["tasks"]["build"].get("inputs").is_none(),
            "inputs must be omitted when $TURBO_DEFAULT$ is mixed with extra globs: {root_json:#}"
        );
        assert_eq!(root_json["tasks"]["dev"]["cache"], Value::Bool(false));

        let web_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == web_dir.join("lpm.json"))
            .unwrap();
        let web_json: Value = serde_json::from_str(&web_write.rendered_json).unwrap();
        assert_eq!(
            web_json["tasks"]["build"]["outputs"],
            serde_json::json!([".next/**"])
        );
        assert_eq!(web_json["tasks"]["build"]["cache"], Value::Bool(true));
        // Member overrides explicitly reset `inputs` and `cacheEnv` so they
        // never silently inherit narrower root settings.
        assert_eq!(web_json["tasks"]["build"]["inputs"], serde_json::json!([]));
        assert_eq!(web_json["tasks"]["build"]["cacheEnv"], Value::Null);
    }

    #[test]
    fn preserves_existing_lpm_json_task_with_warning_instead_of_blocking_migration() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("lpm.json"),
            r#"{"tasks":{"build":{"outputs":["lib/**"],"cache":true}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("turbo.json"),
            r#"{"pipeline":{"build":{"outputs":["dist/**"]},"test":{"dependsOn":["^build"]}}}"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("tasks.build") && w.contains("kept existing")),
            "warnings: {:?}",
            plan.warnings
        );
        let root_write = &plan.files_to_write[0];
        let rendered: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        assert_eq!(
            rendered["tasks"]["build"]["outputs"],
            serde_json::json!(["lib/**"])
        );
        assert_eq!(
            rendered["tasks"]["test"]["dependsOn"],
            serde_json::json!(["^build"])
        );
    }

    #[test]
    fn handles_v1_dollar_env_root_only_tasks_empty_member_outputs_and_duplicate_members() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let web_dir = root.join("apps/web");
        let api_dir = root.join("apps/api");
        let dup_a = root.join("packages/dup-a");
        let dup_b = root.join("packages/dup-b");
        for p in [&web_dir, &api_dir, &dup_a, &dup_b] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(web_dir.join("turbo.json"), "{}").unwrap();
        std::fs::write(
            api_dir.join("turbo.json"),
            r#"{"extends":["//"],"tasks":{"build":{"cache":false}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "globalEnv": ["CI"],
                "pipeline": {
                    "build": {
                        "dependsOn": ["^build", "$API_KEY"],
                        "outputs": ["dist/**"]
                    },
                    "//#lint-root": {
                        "cache": false
                    },
                    "@acme/web#build": {
                        "outputs": []
                    },
                    "@acme/dup#build": {
                        "outputs": ["out/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(
            root,
            &[
                ("@acme/web".to_string(), web_dir.clone()),
                ("@acme/api".to_string(), api_dir.clone()),
                ("@acme/dup".to_string(), dup_a),
                ("@acme/dup".to_string(), dup_b),
            ],
        );
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);

        let root_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == root.join("lpm.json"))
            .unwrap();
        let root_json: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        assert_eq!(
            root_json["tasks"]["build"]["dependsOn"],
            serde_json::json!(["^build"])
        );
        assert_eq!(
            root_json["tasks"]["build"]["cacheEnv"],
            serde_json::json!(["API_KEY", "CI"])
        );
        assert!(root_json["tasks"].get("lint-root").is_none());

        let web_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == web_dir.join("lpm.json"))
            .unwrap();
        let web_json: Value = serde_json::from_str(&web_write.rendered_json).unwrap();
        assert_eq!(web_json["tasks"]["build"]["cache"], Value::Bool(false));

        let api_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == api_dir.join("lpm.json"))
            .unwrap();
        let api_json: Value = serde_json::from_str(&api_write.rendered_json).unwrap();
        assert_eq!(api_json["tasks"]["build"]["cache"], Value::Bool(false));

        assert!(plan.warnings.iter().any(|w| w.contains("//#lint-root")));
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("duplicate workspace member"))
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("package-level Turbo config"))
        );
    }

    #[test]
    fn package_level_turbo_config_forces_cache_false_on_scoped_root_overrides_and_blocks_inheriting_lpm_json()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let web_dir = root.join("apps/web");
        let existing_dir = root.join("apps/existing");
        for p in [&web_dir, &existing_dir] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(
            web_dir.join("turbo.json"),
            r#"{"tasks":{"build":{"cache":false}}}"#,
        )
        .unwrap();
        std::fs::write(
            existing_dir.join("turbo.json"),
            r#"{"tasks":{"build":{"cache":false}}}"#,
        )
        .unwrap();
        std::fs::write(
            existing_dir.join("lpm.json"),
            r#"{"tasks":{"build":{"dependsOn":["codegen"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "tasks": {
                    "build": { "outputs": ["dist/**"] },
                    "@acme/web#build": { "outputs": ["dist/**", "private/**"] }
                }
            }"#,
        )
        .unwrap();

        // 1. Scoped root override targeting a member with its own turbo.json must
        // be forced to `cache: false` with empty outputs.
        let web_plan = build_plan(root, &[("@acme/web".to_string(), web_dir.clone())]);
        assert!(
            !web_plan.has_blocking_errors(),
            "errors: {:?}",
            web_plan.errors
        );
        let web_write = web_plan
            .files_to_write
            .iter()
            .find(|w| w.path == web_dir.join("lpm.json"))
            .unwrap();
        let web_json: Value = serde_json::from_str(&web_write.rendered_json).unwrap();
        assert_eq!(web_json["tasks"]["build"]["cache"], Value::Bool(false));
        assert_eq!(web_json["tasks"]["build"]["outputs"], serde_json::json!([]));

        // 2. Existing member `lpm.json` omitting `"cache": false` while also having
        // its own `turbo.json` must fail with a blocking error rather than inherit root caching.
        let existing_plan = build_plan(root, &[("@acme/existing".to_string(), existing_dir)]);
        assert!(
            existing_plan.has_blocking_errors(),
            "expected blocking error for existing lpm.json inheriting root cache"
        );
    }

    #[test]
    fn turbo_inputs_expand_trailing_slash_dirs_recursively_and_disable_cache_on_mixed_turbo_default()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "tasks": {
                    "build": {
                        "inputs": ["src/", "!src/generated/**"],
                        "outputs": ["dist/**"]
                    },
                    "schema": {
                        "inputs": ["$TURBO_DEFAULT$", "schemas/**/*.graphql"],
                        "outputs": ["gen/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        let root_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == root.join("lpm.json"))
            .unwrap();
        let root_json: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        assert_eq!(root_json["tasks"]["build"]["cache"], Value::Bool(true));
        assert_eq!(
            root_json["tasks"]["build"]["inputs"],
            serde_json::json!(["src/**"])
        );
        assert_eq!(root_json["tasks"]["schema"]["cache"], Value::Bool(false));
    }

    #[test]
    fn turbo_global_dependencies_disables_cache_on_migrated_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "globalDependencies": ["base.json", ".env.*local"],
                "tasks": {
                    "build": {
                        "dependsOn": ["^build"],
                        "outputs": ["dist/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("globalDependencies") && w.contains("disabled caching")),
            "expected globalDependencies cache-disabling warning, got: {:?}",
            plan.warnings
        );
        let root_write = &plan.files_to_write[0];
        let root_json: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        assert_eq!(root_json["tasks"]["build"]["cache"], Value::Bool(false));
    }

    #[test]
    fn turbo_empty_global_dependencies_keeps_caching_enabled_and_omits_obsolete_inputs_warning() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "globalDependencies": [],
                "tasks": {
                    "build": {
                        "outputs": ["dist/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        assert!(
            !plan
                .warnings
                .iter()
                .any(|w| w.contains("narrower than Turbo")),
            "obsolete default-inputs warning should not be emitted: {:?}",
            plan.warnings
        );
        let root_write = &plan.files_to_write[0];
        let root_json: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        assert_eq!(root_json["tasks"]["build"]["cache"], Value::Bool(true));
    }

    #[test]
    fn turbo_cross_package_depends_on_and_turbo_extends_disable_cache() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app_dir = root.join("apps/app");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "tasks": {
                    "app#test": {
                        "dependsOn": ["lib#build"],
                        "outputs": ["coverage/**"]
                    },
                    "lint": {
                        "dependsOn": ["$TURBO_EXTENDS$", "^build"],
                        "outputs": ["lint-report/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[("app".to_string(), app_dir.clone())]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("lib#build") && w.contains("disabled caching")),
            "warnings: {:?}",
            plan.warnings
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("$TURBO_EXTENDS$") && w.contains("disabled caching")),
            "warnings: {:?}",
            plan.warnings
        );

        let app_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == app_dir.join("lpm.json"))
            .unwrap();
        let app_json: Value = serde_json::from_str(&app_write.rendered_json).unwrap();
        assert_eq!(app_json["tasks"]["test"]["cache"], Value::Bool(false));

        let root_write = plan
            .files_to_write
            .iter()
            .find(|w| w.path == root.join("lpm.json"))
            .unwrap();
        let root_json: Value = serde_json::from_str(&root_write.rendered_json).unwrap();
        assert_eq!(root_json["tasks"]["lint"]["cache"], Value::Bool(false));
    }

    #[test]
    fn turbo_non_array_global_dependencies_is_a_blocking_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "globalDependencies": "base.json",
                "tasks": { "build": { "outputs": ["dist/**"] } }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(plan.has_blocking_errors());
        assert!(plan.errors.iter().any(|e| e.contains("globalDependencies")));
    }

    #[test]
    fn turbo_extends_in_env_and_global_env_strips_token_warns_and_disables_cache() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "tasks": {
                    "build": {
                        "env": ["$TURBO_EXTENDS$", "API_URL"],
                        "outputs": ["dist/**"]
                    },
                    "plain": {
                        "outputs": ["out/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(!plan.has_blocking_errors(), "errors: {:?}", plan.errors);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("$TURBO_EXTENDS$") && w.contains("disabled caching")),
            "warnings: {:?}",
            plan.warnings
        );
        let root_json: Value = serde_json::from_str(&plan.files_to_write[0].rendered_json).unwrap();
        assert_eq!(root_json["tasks"]["build"]["cache"], Value::Bool(false));
        assert!(
            !plan.files_to_write[0]
                .rendered_json
                .contains("$TURBO_EXTENDS$"),
            "must never emit literal $TURBO_EXTENDS$ into cacheEnv"
        );
        assert_eq!(root_json["tasks"]["plain"]["cache"], Value::Bool(true));

        // Now test `$TURBO_EXTENDS$` in `globalEnv` disabling cache on all tasks.
        std::fs::write(
            root.join("turbo.json"),
            r#"{
                "globalEnv": ["$TURBO_EXTENDS$", "CI"],
                "tasks": {
                    "plain": { "outputs": ["out/**"] }
                }
            }"#,
        )
        .unwrap();
        let global_plan = build_plan(root, &[]);
        assert!(!global_plan.has_blocking_errors());
        let global_json: Value =
            serde_json::from_str(&global_plan.files_to_write[0].rendered_json).unwrap();
        assert_eq!(global_json["tasks"]["plain"]["cache"], Value::Bool(false));
        assert!(
            !global_plan.files_to_write[0]
                .rendered_json
                .contains("$TURBO_EXTENDS$")
        );
    }
}
