//! Translation from Turborepo's `turbo.json` (`tasks` or legacy `pipeline`)
//! into LPM's `lpm.json` task definitions.

use lpm_common::{BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, read_text_file_capped_nofollow};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const LPM_JSON_SCHEMA_URL: &str = "https://cli.lpm.dev/schemas/lpm.json";

const LPM_DEFAULT_TASK_INPUTS: &[&str] = &[
    "src/**",
    "lib/**",
    "app/**",
    "pages/**",
    "components/**",
    "scripts/**",
    "bin/**",
    "*.js",
    "*.cjs",
    "*.mjs",
    "*.ts",
    "*.tsx",
    "*.jsx",
    "package.json",
    "lpm.json",
    "tsconfig.json",
    "tsconfig.*.json",
    "*.config.js",
    "*.config.ts",
    "*.config.mjs",
];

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

/// Build a translation plan from `<project_dir>/turbo.json` into root and/or
/// member `lpm.json` files without mutating disk.
pub fn build_plan(
    project_dir: &Path,
    workspace_members: &[(String, PathBuf)],
) -> TurboMigrationPlan {
    let mut plan = TurboMigrationPlan::default();
    let turbo_path = project_dir.join("turbo.json");

    let raw = match read_text_file_capped_nofollow(&turbo_path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => content,
        Err(BoundedReadError::NotFound { .. }) => return plan,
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
        "globalDependencies",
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

    let mut global_env: Vec<String> = Vec::new();
    if let Some(val) = root_obj.get("globalEnv") {
        match val.as_array() {
            Some(items) => {
                collect_env_names(
                    items,
                    "globalEnv",
                    &mut global_env,
                    &mut plan.warnings,
                    &mut plan.errors,
                );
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

    let member_map: HashMap<&str, &PathBuf> = workspace_members
        .iter()
        .map(|(name, path)| (name.as_str(), path))
        .collect();

    // Target directory -> sorted map of task_name -> translated TaskConfig JSON.
    let mut per_dir_tasks: BTreeMap<PathBuf, BTreeMap<String, Value>> = BTreeMap::new();

    let mut sorted_keys: Vec<&String> = tasks_obj.keys().collect();
    sorted_keys.sort();

    for raw_key in sorted_keys {
        let task_val = &tasks_obj[raw_key];
        let Some(task_obj) = task_val.as_object() else {
            plan.errors
                .push(format!("turbo.json task `{raw_key}` must be a JSON object"));
            continue;
        };

        let (target_dir, task_name) = if let Some((scope, name)) = raw_key.split_once('#') {
            if name.is_empty() {
                plan.errors.push(format!(
                    "turbo.json task `{raw_key}` has an empty task name"
                ));
                continue;
            }
            if scope == "//" {
                (project_dir.to_path_buf(), name.to_string())
            } else if let Some(member_dir) = member_map.get(scope) {
                ((*member_dir).clone(), name.to_string())
            } else {
                plan.warnings.push(format!(
                    "turbo.json task `{raw_key}` targets workspace member `{scope}`, which was not found; skipped"
                ));
                continue;
            }
        } else {
            (project_dir.to_path_buf(), raw_key.clone())
        };

        let Some(translated) = translate_task(
            raw_key,
            task_obj,
            &global_env,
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
        let mut had_conflict = false;

        for (task_name, task_val) in tasks {
            if let Some(existing_val) = merged_tasks.get(&task_name) {
                if existing_val != &task_val {
                    plan.errors.push(format!(
                        "{} already defines `tasks.{task_name}` with different settings; reconcile before migrating",
                        target_path.display()
                    ));
                    had_conflict = true;
                }
            } else {
                merged_tasks.insert(task_name.clone(), task_val);
                tasks_added.push(task_name);
            }
        }

        if had_conflict || tasks_added.is_empty() {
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

        plan.files_to_write.push(TurboLpmJsonWrite {
            path: target_path,
            tasks_added,
            rendered_json: rendered,
        });
    }

    plan
}

fn translate_task(
    raw_key: &str,
    task_obj: &Map<String, Value>,
    global_env: &[String],
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> Option<Value> {
    for unsupported in [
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
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.dependsOn` token `$TURBO_EXTENDS$` was skipped"
                        ));
                        continue;
                    }
                    if dep.contains('#') {
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.dependsOn` cross-package edge `{dep}` is not supported in `lpm.json` and was skipped"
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

    let mut outputs: Vec<String> = Vec::new();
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
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.outputs` negated glob `{pattern}` is not supported in `lpm.json` and was skipped"
                        ));
                        continue;
                    }
                    if pattern.contains("$TURBO_") {
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.outputs` token `{pattern}` is not supported in `lpm.json` and was skipped"
                        ));
                        continue;
                    }
                    if let Err(reason) = lpm_common::validate_project_glob(pattern) {
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.outputs` glob `{pattern}` was skipped ({reason})"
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
    if let Some(val) = task_obj.get("inputs") {
        match val.as_array() {
            Some(items) => {
                let mut saw_turbo_default = false;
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
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` negated glob `{pattern}` is not supported in `lpm.json` and was skipped"
                        ));
                        continue;
                    }
                    if pattern.contains("$TURBO_") {
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` token `{pattern}` is not supported in `lpm.json` and was skipped"
                        ));
                        continue;
                    }
                    if let Err(reason) = lpm_common::validate_project_glob(pattern) {
                        warnings.push(format!(
                            "turbo.json task `{raw_key}.inputs` glob `{pattern}` was skipped ({reason})"
                        ));
                        continue;
                    }
                    custom_inputs.push(pattern.to_string());
                }
                if saw_turbo_default && !custom_inputs.is_empty() {
                    for default_glob in LPM_DEFAULT_TASK_INPUTS {
                        inputs.push((*default_glob).to_string());
                    }
                    for custom in custom_inputs {
                        if !inputs.iter().any(|existing| existing == &custom) {
                            inputs.push(custom);
                        }
                    }
                } else if !saw_turbo_default {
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

    let mut env_vars: Vec<String> = Vec::new();
    if let Some(val) = task_obj.get("env") {
        match val.as_array() {
            Some(items) => {
                collect_env_names(
                    items,
                    &format!("tasks.{raw_key}.env"),
                    &mut env_vars,
                    warnings,
                    errors,
                );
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
    if !depends_on.is_empty() {
        out.insert(
            "dependsOn".to_string(),
            Value::Array(depends_on.into_iter().map(Value::String).collect()),
        );
    }

    let cache_enabled = if persistent || explicit_cache == Some(false) {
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
        false
    };

    if !outputs.is_empty() {
        out.insert(
            "outputs".to_string(),
            Value::Array(outputs.into_iter().map(Value::String).collect()),
        );
    }

    if !inputs.is_empty() {
        out.insert(
            "inputs".to_string(),
            Value::Array(inputs.into_iter().map(Value::String).collect()),
        );
    }

    if cache_enabled && (!env_vars.is_empty() || !global_env.is_empty()) {
        let mut combined: BTreeSet<String> = BTreeSet::new();
        combined.extend(global_env.iter().cloned());
        combined.extend(env_vars);
        if !combined.is_empty() {
            out.insert(
                "cacheEnv".to_string(),
                Value::Array(combined.into_iter().map(Value::String).collect()),
            );
        }
    }

    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn collect_env_names(
    items: &[Value],
    field_label: &str,
    dest: &mut Vec<String>,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    for item in items {
        let Some(name) = item.as_str() else {
            errors.push(format!(
                "turbo.json `{field_label}` entries must be strings"
            ));
            continue;
        };
        if name.starts_with('!') || name.contains('*') {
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
        assert_eq!(root_json["tasks"]["build"]["cache"], Value::Bool(true));
        assert_eq!(
            root_json["tasks"]["build"]["dependsOn"],
            serde_json::json!(["^build"])
        );
        assert_eq!(
            root_json["tasks"]["build"]["outputs"],
            serde_json::json!(["dist/**"])
        );
        assert_eq!(
            root_json["tasks"]["build"]["cacheEnv"],
            serde_json::json!(["API_URL", "CI"])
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
    }

    #[test]
    fn blocks_when_existing_lpm_json_defines_conflicting_task() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("lpm.json"),
            r#"{"tasks":{"build":{"outputs":["lib/**"],"cache":true}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("turbo.json"),
            r#"{"pipeline":{"build":{"outputs":["dist/**"]}}}"#,
        )
        .unwrap();

        let plan = build_plan(root, &[]);
        assert!(plan.has_blocking_errors());
        assert!(
            plan.errors
                .iter()
                .any(|e| e.contains("tasks.build") && e.contains("different settings"))
        );
    }
}
