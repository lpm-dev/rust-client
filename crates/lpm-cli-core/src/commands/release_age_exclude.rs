use lpm_common::LpmError;
use std::path::Path;

const SCHEMA_VERSION: u32 = 1;
const PROJECT_COMMAND: &str = "trust release-age-exclude";
const USER_COMMAND: &str = "config release-age-exclude";
const PROJECT_SCOPE: &str = "project";
const USER_SCOPE: &str = "user";
const PROJECT_KEY: &str = "minimumReleaseAgeExclude";
pub(crate) const USER_KEY: &str = "minimum-release-age-exclude";

#[derive(Clone, Copy, Debug)]
pub(crate) enum ReleaseAgeExcludeOperation<'a> {
    Add(&'a str),
    Remove(&'a str),
    List,
}

impl<'a> ReleaseAgeExcludeOperation<'a> {
    fn action(self) -> &'static str {
        match self {
            Self::Add(_) => "add",
            Self::Remove(_) => "remove",
            Self::List => "list",
        }
    }

    fn selector(self) -> Option<&'a str> {
        match self {
            Self::Add(selector) | Self::Remove(selector) => Some(selector),
            Self::List => None,
        }
    }

    pub(crate) fn mutates(self) -> bool {
        !matches!(self, Self::List)
    }
}

#[derive(Debug)]
struct EditResult {
    exclusions: Vec<String>,
    selector: Option<String>,
    changed: bool,
    normalized: bool,
}

impl EditResult {
    fn storage_changed(&self) -> bool {
        self.changed || self.normalized
    }
}

pub(crate) fn parse_config_operation<'a>(
    action: Option<&'a str>,
    selector: Option<&'a str>,
    set: Option<&str>,
) -> Result<ReleaseAgeExcludeOperation<'a>, LpmError> {
    if set.is_some() {
        return Err(usage_error());
    }
    match (action, selector) {
        (Some("add"), Some(selector)) => Ok(ReleaseAgeExcludeOperation::Add(selector)),
        (Some("remove"), Some(selector)) => Ok(ReleaseAgeExcludeOperation::Remove(selector)),
        (Some("list"), None) => Ok(ReleaseAgeExcludeOperation::List),
        _ => Err(usage_error()),
    }
}

fn usage_error() -> LpmError {
    LpmError::Config(
        "usage: `lpm config release-age-exclude add <selector>`, `remove <selector>`, or `list`"
            .into(),
    )
}

pub(crate) fn run_project(
    project_dir: &Path,
    operation: ReleaseAgeExcludeOperation<'_>,
    json_output: bool,
) -> Result<(), LpmError> {
    let (manifest_path, mut manifest, result) = prepare_project_edit(project_dir, operation)?;
    let warnings = if matches!(operation, ReleaseAgeExcludeOperation::Add(_)) {
        project_exclusion_warnings(project_dir, &manifest, result.selector.as_deref())?
    } else {
        Vec::new()
    };
    if result.storage_changed() {
        set_project_exclusions(&mut manifest, &result.exclusions)?;
        write_project_manifest(&manifest_path, &manifest)?;
    }
    print_result(
        PROJECT_COMMAND,
        PROJECT_SCOPE,
        operation,
        &result,
        &warnings,
        json_output,
    )
}

#[derive(Debug, serde::Serialize)]
struct ExclusionWarning {
    code: &'static str,
    message: String,
}

fn project_exclusion_warnings(
    project_dir: &Path,
    manifest: &serde_json::Value,
    selector: Option<&str>,
) -> Result<Vec<ExclusionWarning>, LpmError> {
    let Some(selector) = selector else {
        return Ok(Vec::new());
    };
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    let global = lpm_cli_config::GlobalConfig::load_checked()?;
    let global_age = global.get_u64(lpm_cli_config::release_age_config::GLOBAL_KEY);
    let project_age = manifest
        .pointer("/lpm/minimumReleaseAge")
        .and_then(serde_json::Value::as_u64);
    let active_user_age = effective
        .posture
        .minimum_release_age_secs()
        .max(global_age.unwrap_or(0));
    let active_age = crate::release_age_config::project_active_release_age_secs(
        project_dir,
        project_age,
        global_age,
        effective.posture.minimum_release_age_secs(),
    )?;
    if effective.managed_floors.cooldown_is_active(active_age) {
        if !lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
            selector,
            &effective.managed_floors.minimum_release_age_exclude,
        ) {
            return Ok(vec![ExclusionWarning {
                code: "release_age_exclusion_blocked_by_managed_policy",
                message: format!(
                    "Saved `{selector}` to package.json, but the active managed security policy controls release-age cooldown and will reject this exclusion during install unless an administrator adds it to the managed policy."
                ),
            }]);
        }
        return Ok(Vec::new());
    }
    if active_user_age > 0
        && !lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
            selector,
            &effective.approved_posture.minimum_release_age_exclude,
        )
    {
        return Ok(vec![ExclusionWarning {
            code: "release_age_exclusion_requires_approval",
            message: format!(
                "Saved `{selector}` to package.json, but an active release-age cooldown is enforced on this machine; installs will require approval (`lpm security unlock cooldown-bypass --project . --package {}`) for this exclusion to take effect.",
                crate::security_approval::quote_shell_arg(selector),
            ),
        }]);
    }
    Ok(Vec::new())
}

pub(crate) fn validate_project(
    project_dir: &Path,
    operation: ReleaseAgeExcludeOperation<'_>,
) -> Result<(), LpmError> {
    prepare_project_edit(project_dir, operation).map(|_| ())
}

fn prepare_project_edit(
    project_dir: &Path,
    operation: ReleaseAgeExcludeOperation<'_>,
) -> Result<(std::path::PathBuf, serde_json::Value, EditResult), LpmError> {
    let manifest_path = project_dir.join("package.json");
    let content = match lpm_common::read_text_regular_file_capped_with_metadata(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((content, _)) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Err(LpmError::NotFound(
                "lpm trust release-age-exclude requires a package.json in the current directory."
                    .into(),
            ));
        }
        Err(error) => return Err(LpmError::PackageJson(error.to_string())),
    };
    let manifest: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|error| {
            LpmError::PackageJson(format!("failed to parse package.json: {error}"))
        })?;
    if !manifest.is_object() {
        return Err(LpmError::PackageJson(
            "package.json must contain a JSON object at the top level".into(),
        ));
    }

    let existing = project_exclusions(&manifest)?;
    let result = edit_exclusions(
        "package.json > lpm > minimumReleaseAgeExclude",
        existing,
        operation,
    )?;
    Ok((manifest_path, manifest, result))
}

pub(crate) async fn run_user(
    config_path: &Path,
    operation: ReleaseAgeExcludeOperation<'_>,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = if operation.mutates() {
        crate::commands::config::update_config(config_path, |config| {
            let existing = user_exclusions(config_path, config.table())?;
            let result = edit_exclusions(
                "~/.lpm/config.toml > minimum-release-age-exclude",
                existing,
                operation,
            )?;
            let storage_changed = result.storage_changed();
            if result.changed {
                let selector = result
                    .selector
                    .as_deref()
                    .expect("a changed exclusion edit has a selector");
                crate::security_approval::authorize_persistent_release_age_exclusion(
                    selector,
                    matches!(operation, ReleaseAgeExcludeOperation::Add(_)),
                    json_output,
                    &format!(
                        "lpm config release-age-exclude {} {selector}",
                        operation.action()
                    ),
                )?;
            }
            if storage_changed {
                set_user_exclusions(config, &result.exclusions);
            }
            Ok((result, storage_changed))
        })
        .await?
    } else {
        let config = read_user_config(config_path)?;
        let table = config.as_table().ok_or_else(|| {
            LpmError::Config("~/.lpm/config.toml must be a TOML table at the top level".into())
        })?;
        let existing = user_exclusions(config_path, table)?;
        edit_exclusions(
            "~/.lpm/config.toml > minimum-release-age-exclude",
            existing,
            operation,
        )?
    };
    print_result(
        USER_COMMAND,
        USER_SCOPE,
        operation,
        &result,
        &[],
        json_output,
    )
}

fn edit_exclusions(
    source: &str,
    existing: Vec<String>,
    operation: ReleaseAgeExcludeOperation<'_>,
) -> Result<EditResult, LpmError> {
    let mut exclusions =
        crate::release_age_config::validate_release_age_excludes(source, &existing)?;
    let normalized = operation.mutates() && exclusions != existing;
    let selector = operation
        .selector()
        .map(|selector| {
            crate::release_age_config::validate_release_age_excludes(
                source,
                &[selector.to_string()],
            )
            .map(|mut selectors| {
                selectors
                    .pop()
                    .expect("one selector validates to one value")
            })
        })
        .transpose()?;
    let changed = match operation {
        ReleaseAgeExcludeOperation::Add(_) => {
            let selector = selector.as_ref().expect("add has a selector");
            if exclusions.iter().any(|entry| entry == selector) {
                false
            } else {
                exclusions.push(selector.clone());
                true
            }
        }
        ReleaseAgeExcludeOperation::Remove(_) => {
            let selector = selector.as_ref().expect("remove has a selector");
            let previous_len = exclusions.len();
            exclusions.retain(|entry| entry != selector);
            exclusions.len() != previous_len
        }
        ReleaseAgeExcludeOperation::List => false,
    };
    Ok(EditResult {
        exclusions,
        selector,
        changed,
        normalized,
    })
}

fn project_exclusions(manifest: &serde_json::Value) -> Result<Vec<String>, LpmError> {
    let Some(lpm) = manifest.get("lpm") else {
        return Ok(Vec::new());
    };
    let Some(lpm) = lpm.as_object() else {
        return Err(LpmError::PackageJson(
            "package.json > lpm must be an object".into(),
        ));
    };
    let Some(value) = lpm.get(PROJECT_KEY) else {
        return Ok(Vec::new());
    };
    string_array(
        value,
        "package.json > lpm > minimumReleaseAgeExclude must be an array of strings",
    )
}

fn set_project_exclusions(
    manifest: &mut serde_json::Value,
    exclusions: &[String],
) -> Result<(), LpmError> {
    let root = manifest.as_object_mut().ok_or_else(|| {
        LpmError::PackageJson("package.json must contain a JSON object at the top level".into())
    })?;
    if exclusions.is_empty() {
        let remove_lpm = if let Some(lpm) = root.get_mut("lpm") {
            let lpm = lpm.as_object_mut().ok_or_else(|| {
                LpmError::PackageJson("package.json > lpm must be an object".into())
            })?;
            lpm.shift_remove(PROJECT_KEY);
            lpm.is_empty()
        } else {
            false
        };
        if remove_lpm {
            root.shift_remove("lpm");
        }
        return Ok(());
    }

    let lpm = root
        .entry("lpm")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| LpmError::PackageJson("package.json > lpm must be an object".into()))?;
    lpm.insert(PROJECT_KEY.to_string(), serde_json::json!(exclusions));
    Ok(())
}

fn write_project_manifest(path: &Path, manifest: &serde_json::Value) -> Result<(), LpmError> {
    let original =
        lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok();
    let content = match original.as_deref() {
        Some(orig) => lpm_common::json_edit::format_json_like_original(orig, manifest),
        None => serde_json::to_string_pretty(manifest).map(|s| format!("{s}\n")),
    }
    .map_err(|error| LpmError::PackageJson(format!("failed to serialize package.json: {error}")))?;
    lpm_common::write_file_atomic(path, content).map_err(LpmError::Io)
}

fn read_user_config(path: &Path) -> Result<toml::Value, LpmError> {
    let content =
        match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok(toml::Value::Table(toml::map::Map::new()));
            }
            Err(error) => return Err(LpmError::Config(error.to_string())),
        };
    let config: toml::Value = toml::from_str(&content).map_err(|error| {
        LpmError::Config(format!("failed to parse {}: {error}", path.display()))
    })?;
    if !config.is_table() {
        return Err(LpmError::Config(format!(
            "{} must be a TOML table at the top level",
            path.display()
        )));
    }
    Ok(config)
}

fn user_exclusions(
    path: &Path,
    config: &toml::map::Map<String, toml::Value>,
) -> Result<Vec<String>, LpmError> {
    let Some(value) = config.get(USER_KEY) else {
        return Ok(Vec::new());
    };
    string_array(
        value,
        &format!(
            "{}: `{USER_KEY}` must be an array of strings",
            path.display()
        ),
    )
}

fn string_array<T>(value: &T, shape_error: &str) -> Result<Vec<String>, LpmError>
where
    T: StringArrayValue,
{
    value
        .string_array()
        .ok_or_else(|| LpmError::Config(shape_error.to_string()))
}

trait StringArrayValue {
    fn string_array(&self) -> Option<Vec<String>>;
}

impl StringArrayValue for serde_json::Value {
    fn string_array(&self) -> Option<Vec<String>> {
        self.as_array()?
            .iter()
            .map(|entry| entry.as_str().map(str::to_string))
            .collect()
    }
}

impl StringArrayValue for toml::Value {
    fn string_array(&self) -> Option<Vec<String>> {
        self.as_array()?
            .iter()
            .map(|entry| entry.as_str().map(str::to_string))
            .collect()
    }
}

fn set_user_exclusions(config: &mut crate::commands::config::GlobalConfig, exclusions: &[String]) {
    let table = config.table_mut();
    if exclusions.is_empty() {
        table.remove(USER_KEY);
    } else {
        table.insert(
            USER_KEY.to_string(),
            toml::Value::Array(
                exclusions
                    .iter()
                    .map(|entry| toml::Value::String(entry.clone()))
                    .collect(),
            ),
        );
    }
}

fn build_result_json(
    command: &str,
    scope: &str,
    operation: ReleaseAgeExcludeOperation<'_>,
    result: &EditResult,
    warnings: &[ExclusionWarning],
    security_warnings: &[crate::security_approval::SecurityWarning],
) -> serde_json::Value {
    let mut envelope = if let Some(selector) = result.selector.as_ref() {
        serde_json::json!({
            "success": true,
            "schema_version": SCHEMA_VERSION,
            "command": command,
            "scope": scope,
            "action": operation.action(),
            "selector": selector,
            "changed": result.changed,
            "normalized": result.normalized,
            "count": result.exclusions.len(),
            "exclusions": result.exclusions,
        })
    } else {
        serde_json::json!({
            "success": true,
            "schema_version": SCHEMA_VERSION,
            "command": command,
            "scope": scope,
            "action": operation.action(),
            "changed": result.changed,
            "normalized": result.normalized,
            "count": result.exclusions.len(),
            "exclusions": result.exclusions,
        })
    };
    let mut combined_warnings: Vec<serde_json::Value> = warnings
        .iter()
        .map(|warning| serde_json::json!(warning))
        .collect();
    combined_warnings.extend(
        security_warnings
            .iter()
            .map(|warning| serde_json::json!(warning)),
    );
    if !combined_warnings.is_empty() {
        envelope["warnings"] = serde_json::Value::Array(combined_warnings);
    }
    envelope
}

fn print_result(
    command: &str,
    scope: &str,
    operation: ReleaseAgeExcludeOperation<'_>,
    result: &EditResult,
    warnings: &[ExclusionWarning],
    json_output: bool,
) -> Result<(), LpmError> {
    let security_warnings = crate::security_approval::take_security_warnings();
    if json_output {
        let envelope = build_result_json(
            command,
            scope,
            operation,
            result,
            warnings,
            &security_warnings,
        );
        println!("{}", serde_json::to_string_pretty(&envelope)?);
        return Ok(());
    }

    match operation {
        ReleaseAgeExcludeOperation::List => {
            if result.exclusions.is_empty() {
                println!("No {scope} release-age exclusions configured");
            } else {
                println!("{} release-age exclusions", title_case(scope));
                for exclusion in &result.exclusions {
                    println!("  {}", lpm_common::sanitize_terminal_inline(exclusion));
                }
            }
        }
        ReleaseAgeExcludeOperation::Add(_) => {
            let selector = display_selector(result);
            let normalization = normalization_suffix(result);
            if result.changed {
                crate::install_ui::done_untrusted(&format!(
                    "Added {selector} to {scope} release-age exclusions{normalization}"
                ));
            } else {
                crate::install_ui::done_untrusted(&format!(
                    "{selector} is already in {scope} release-age exclusions{normalization}"
                ));
            }
            for warning in warnings {
                crate::install_ui::warn_untrusted(&warning.message);
            }
        }
        ReleaseAgeExcludeOperation::Remove(_) => {
            let selector = display_selector(result);
            let normalization = normalization_suffix(result);
            if result.changed {
                crate::install_ui::done_untrusted(&format!(
                    "Removed {selector} from {scope} release-age exclusions{normalization}"
                ));
            } else {
                crate::install_ui::done_untrusted(&format!(
                    "{selector} was not in {scope} release-age exclusions{normalization}"
                ));
            }
        }
    }
    Ok(())
}

fn normalization_suffix(result: &EditResult) -> &'static str {
    if result.normalized {
        " (normalized existing entries)"
    } else {
        ""
    }
}

fn display_selector(result: &EditResult) -> String {
    lpm_common::sanitize_terminal_inline(
        result
            .selector
            .as_deref()
            .expect("add and remove results have selectors"),
    )
    .into_owned()
}

fn title_case(value: &str) -> String {
    let mut characters = value.chars();
    match characters.next() {
        Some(first) => first.to_uppercase().chain(characters).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_add_reports_selector_unchanged_after_storage_normalization() {
        let result = edit_exclusions(
            "test",
            vec!["react".to_string(), "react".to_string()],
            ReleaseAgeExcludeOperation::Add("react"),
        )
        .unwrap();

        assert!(!result.changed);
        assert!(result.normalized);
        assert_eq!(result.exclusions, ["react"]);
    }

    #[test]
    fn absent_remove_reports_selector_unchanged_after_storage_normalization() {
        let result = edit_exclusions(
            "test",
            vec!["react".to_string(), "react".to_string()],
            ReleaseAgeExcludeOperation::Remove("lodash"),
        )
        .unwrap();

        assert!(!result.changed);
        assert!(result.normalized);
        assert_eq!(result.exclusions, ["react"]);
    }

    #[test]
    fn result_json_merges_exclusion_and_security_warnings() {
        let result = EditResult {
            exclusions: Vec::new(),
            selector: Some("left-pad".to_string()),
            changed: true,
            normalized: false,
        };
        let envelope = build_result_json(
            USER_COMMAND,
            USER_SCOPE,
            ReleaseAgeExcludeOperation::Remove("left-pad"),
            &result,
            &[ExclusionWarning {
                code: "release_age_exclusion_requires_approval",
                message: "exclusion needs approval".to_string(),
            }],
            &[crate::security_approval::SecurityWarning {
                code: "security_floor_unsigned".to_string(),
                message: "floor unsigned".to_string(),
            }],
        );
        let warnings = envelope["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 2);
        assert_eq!(
            warnings[0]["code"],
            "release_age_exclusion_requires_approval"
        );
        assert_eq!(warnings[1]["code"], "security_floor_unsigned");
    }

    #[test]
    fn project_exclusion_warnings_detect_managed_strict_policy_with_npmrc_fallback_age() {
        let dir = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let manifest = serde_json::json!({ "name": "app", "version": "1.0.0" });
        std::fs::write(project.path().join("package.json"), manifest.to_string()).unwrap();
        std::fs::write(project.path().join(".npmrc"), "min-release-age=7\n").unwrap();
        crate::security_approval::test_support::with_test_env(dir.path(), || {
            std::fs::write(
                dir.path().join("managed-security-policy.toml"),
                "release-age-policy = \"strict\"\n",
            )
            .unwrap();

            let warnings =
                project_exclusion_warnings(project.path(), &manifest, Some("fresh-pkg")).unwrap();
            assert_eq!(warnings.len(), 1);
            assert_eq!(
                warnings[0].code,
                "release_age_exclusion_blocked_by_managed_policy"
            );
        });
    }
}
