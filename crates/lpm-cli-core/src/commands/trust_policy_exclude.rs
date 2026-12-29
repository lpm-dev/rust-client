use lpm_common::LpmError;
use lpm_resolver::TrustPolicyExclusion;
use std::collections::BTreeSet;
use std::path::Path;

const SCHEMA_VERSION: u32 = 1;
const USER_COMMAND: &str = "config trust-policy-exclude";
const USER_SCOPE: &str = "user";
pub(crate) const USER_KEY: &str = crate::trust_policy_config::TRUST_POLICY_EXCLUDE_KEY;

#[derive(Clone, Copy, Debug)]
pub(crate) enum TrustPolicyExcludeOperation<'a> {
    Add(&'a str),
    Remove(&'a str),
    List,
}

impl<'a> TrustPolicyExcludeOperation<'a> {
    fn action(self) -> &'static str {
        match self {
            Self::Add(_) => "add",
            Self::Remove(_) => "remove",
            Self::List => "list",
        }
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
) -> Result<TrustPolicyExcludeOperation<'a>, LpmError> {
    if set.is_some() {
        return Err(usage_error());
    }
    match (action, selector) {
        (Some("add"), Some(selector)) => Ok(TrustPolicyExcludeOperation::Add(selector)),
        (Some("remove"), Some(selector)) => Ok(TrustPolicyExcludeOperation::Remove(selector)),
        (Some("list"), None) => Ok(TrustPolicyExcludeOperation::List),
        _ => Err(usage_error()),
    }
}

fn usage_error() -> LpmError {
    LpmError::Config(
        "usage: `lpm config trust-policy-exclude add <selector>`, `remove <selector>`, or `list`"
            .into(),
    )
}

pub(crate) async fn run_user(
    config_path: &Path,
    operation: TrustPolicyExcludeOperation<'_>,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = match operation {
        TrustPolicyExcludeOperation::List => {
            let existing = read_user_exclusions_from_path(config_path)?;
            apply_operation(&existing, operation)?
        }
        TrustPolicyExcludeOperation::Add(_) | TrustPolicyExcludeOperation::Remove(_) => {
            crate::commands::config::update_config(config_path, |config| {
                let existing = read_raw_user_exclusions(config, config_path)?;
                let result = apply_operation(&existing, operation)?;
                if let Some(selector) = result.selector.as_deref() {
                    let adding = matches!(operation, TrustPolicyExcludeOperation::Add(_));
                    if adding {
                        crate::security_floor::reject_trust_policy_exclusion_addition(config)?;
                    }
                    let command_hint = format!(
                        "lpm config trust-policy-exclude {} {}",
                        operation.action(),
                        crate::security_approval::quote_shell_arg(selector),
                    );
                    crate::security_approval::authorize_persistent_trust_policy_exclusion(
                        selector,
                        adding,
                        json_output,
                        &command_hint,
                    )?;
                }
                if result.storage_changed() {
                    set_user_exclusions(config, &result.exclusions);
                }
                let mutated = result.storage_changed();
                Ok((result, mutated))
            })
            .await?
        }
    };

    print_result(operation, &result, json_output)
}

fn read_user_exclusions_from_path(path: &Path) -> Result<Vec<String>, LpmError> {
    let value =
        match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => toml::from_str::<toml::Value>(&content).map_err(|error| {
                LpmError::Config(format!("failed to parse {}: {error}", path.display()))
            })?,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok(Vec::new());
            }
            Err(error) => return Err(LpmError::Config(error.to_string())),
        };
    let config = crate::commands::config::GlobalConfig::from_value(value)?;
    read_raw_user_exclusions(&config, path)
}

fn read_raw_user_exclusions(
    config: &crate::commands::config::GlobalConfig,
    path: &Path,
) -> Result<Vec<String>, LpmError> {
    let Some(value) = config.get_value(USER_KEY) else {
        return Ok(Vec::new());
    };
    let array = value.as_array().ok_or_else(|| {
        LpmError::Config(format!(
            "{}: `{USER_KEY}` must be an array of strings",
            path.display()
        ))
    })?;
    let mut raw = Vec::with_capacity(array.len());
    for entry in array {
        let s = entry.as_str().ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `{USER_KEY}` must be an array of strings",
                path.display()
            ))
        })?;
        raw.push(s.to_string());
    }
    Ok(raw)
}

fn apply_operation(
    existing: &[String],
    operation: TrustPolicyExcludeOperation<'_>,
) -> Result<EditResult, LpmError> {
    let mut canonical = BTreeSet::new();
    for entry in existing {
        let parsed = entry.parse::<TrustPolicyExclusion>().map_err(|reason| {
            LpmError::Config(format!("invalid `{USER_KEY}` selector '{entry}': {reason}"))
        })?;
        canonical.insert(parsed.to_string());
    }
    let before_normalized: Vec<String> = canonical.iter().cloned().collect();
    let normalized = before_normalized.as_slice() != existing;

    match operation {
        TrustPolicyExcludeOperation::List => Ok(EditResult {
            exclusions: before_normalized,
            selector: None,
            changed: false,
            normalized: false,
        }),
        TrustPolicyExcludeOperation::Add(raw) => {
            let parsed = raw.parse::<TrustPolicyExclusion>().map_err(|reason| {
                LpmError::Config(format!("invalid `{USER_KEY}` selector '{raw}': {reason}"))
            })?;
            let selector = parsed.to_string();
            let changed = canonical.insert(selector.clone());
            Ok(EditResult {
                exclusions: canonical.into_iter().collect(),
                selector: Some(selector),
                changed,
                normalized,
            })
        }
        TrustPolicyExcludeOperation::Remove(raw) => {
            let parsed = raw.parse::<TrustPolicyExclusion>().map_err(|reason| {
                LpmError::Config(format!("invalid `{USER_KEY}` selector '{raw}': {reason}"))
            })?;
            let selector = parsed.to_string();
            let changed = canonical.remove(&selector);
            Ok(EditResult {
                exclusions: canonical.into_iter().collect(),
                selector: Some(selector),
                changed,
                normalized,
            })
        }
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
    operation: TrustPolicyExcludeOperation<'_>,
    result: &EditResult,
    security_warnings: &[crate::security_approval::SecurityWarning],
) -> serde_json::Value {
    let mut envelope = if let Some(selector) = result.selector.as_ref() {
        serde_json::json!({
            "success": true,
            "schema_version": SCHEMA_VERSION,
            "command": USER_COMMAND,
            "scope": USER_SCOPE,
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
            "command": USER_COMMAND,
            "scope": USER_SCOPE,
            "action": operation.action(),
            "changed": result.changed,
            "normalized": result.normalized,
            "count": result.exclusions.len(),
            "exclusions": result.exclusions,
        })
    };
    if !security_warnings.is_empty() {
        envelope["warnings"] = serde_json::json!(security_warnings);
    }
    envelope
}

fn print_result(
    operation: TrustPolicyExcludeOperation<'_>,
    result: &EditResult,
    json_output: bool,
) -> Result<(), LpmError> {
    let security_warnings = crate::security_approval::take_security_warnings();
    if json_output {
        let envelope = build_result_json(operation, result, &security_warnings);
        println!("{}", serde_json::to_string_pretty(&envelope)?);
        return Ok(());
    }

    match operation {
        TrustPolicyExcludeOperation::List => {
            if result.exclusions.is_empty() {
                println!("No {USER_SCOPE} trust-policy exclusions configured");
            } else {
                println!("User trust-policy exclusions");
                for exclusion in &result.exclusions {
                    println!("  {}", lpm_common::sanitize_terminal_inline(exclusion));
                }
            }
        }
        TrustPolicyExcludeOperation::Add(_) => {
            let selector = lpm_common::sanitize_terminal_inline(
                result.selector.as_deref().unwrap_or_default(),
            );
            if result.changed {
                crate::install_ui::done_untrusted(&format!(
                    "Added {selector} to {USER_SCOPE} trust-policy exclusions"
                ));
            } else {
                crate::install_ui::done_untrusted(&format!(
                    "{selector} is already in {USER_SCOPE} trust-policy exclusions"
                ));
            }
        }
        TrustPolicyExcludeOperation::Remove(_) => {
            let selector = lpm_common::sanitize_terminal_inline(
                result.selector.as_deref().unwrap_or_default(),
            );
            if result.changed {
                crate::install_ui::done_untrusted(&format!(
                    "Removed {selector} from {USER_SCOPE} trust-policy exclusions"
                ));
            } else {
                crate::install_ui::done_untrusted(&format!(
                    "{selector} was not in {USER_SCOPE} trust-policy exclusions"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_json_attaches_security_warnings_when_present() {
        let result = EditResult {
            exclusions: Vec::new(),
            selector: Some("left-pad".to_string()),
            changed: true,
            normalized: false,
        };
        let envelope = build_result_json(
            TrustPolicyExcludeOperation::Remove("left-pad"),
            &result,
            &[crate::security_approval::SecurityWarning {
                code: "security_floor_unsigned".to_string(),
                message: "floor unsigned".to_string(),
            }],
        );
        let warnings = envelope["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0]["code"], "security_floor_unsigned");
    }
}
