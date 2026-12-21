use lpm_common::LpmError;
use std::path::Path;

const PROJECT_KEY: &str = "workspace.changed-files-ignore-pattern";
const TEST_PATTERN_PROJECT_KEY: &str = "workspace.test-pattern";

pub fn resolve_changed_files_ignore_patterns(
    workspace_root: &Path,
    cli_patterns: &[String],
) -> Result<Vec<String>, LpmError> {
    let project_path = workspace_root.join("lpm.toml");
    let mut patterns =
        read_project_changed_files_ignore_patterns_from_file(&project_path)?.unwrap_or_default();
    patterns.extend_from_slice(cli_patterns);
    Ok(patterns)
}

pub fn resolve_test_patterns(
    workspace_root: &Path,
    cli_patterns: &[String],
) -> Result<Vec<String>, LpmError> {
    let project_path = workspace_root.join("lpm.toml");
    let mut patterns = read_project_test_patterns_from_file(&project_path)?.unwrap_or_default();
    patterns.extend_from_slice(cli_patterns);
    Ok(patterns)
}

/// Format the substring → glob migration hint when a filter set returns
/// no matches and at least one filter looks like a bare name.
pub fn format_no_match_hint(raw_filters: &[String]) -> Option<String> {
    let suggestions: Vec<String> = raw_filters
        .iter()
        .filter(|raw| looks_like_bare_name(raw))
        .map(|raw| {
            format!(
                "    {raw:?}  →  use {0:?} (any name containing '{raw}')  or  {1:?} (suffix-after-scope)",
                format!("*{raw}*"),
                format!("*/{raw}"),
            )
        })
        .collect();

    if suggestions.is_empty() {
        return None;
    }

    Some(format!(
        "removed the legacy substring matcher (design decision D2).\n\
         Bare names are now strict exact matches. To recover the old behavior:\n\n\
         {}\n\n\
         See `lpm filter --help` for the full grammar reference.",
        suggestions.join("\n")
    ))
}

pub fn format_no_match_hint_for_sets(filters: &[String], filter_prod: &[String]) -> Option<String> {
    if filter_prod.is_empty() {
        return format_no_match_hint(filters);
    }

    let mut combined = Vec::with_capacity(filters.len() + filter_prod.len());
    combined.extend_from_slice(filters);
    combined.extend_from_slice(filter_prod);
    format_no_match_hint(&combined)
}

fn looks_like_bare_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    !trimmed.contains('*')
        && !trimmed.contains('?')
        && !trimmed.starts_with("./")
        && !trimmed.starts_with("../")
        && !trimmed.starts_with('[')
        && !trimmed.starts_with('{')
        && !trimmed.contains('{')
        && !trimmed.contains('}')
        && !trimmed.starts_with('!')
        && !trimmed.contains("...")
}

fn read_project_changed_files_ignore_patterns_from_file(
    path: &Path,
) -> Result<Option<Vec<String>>, LpmError> {
    let Some(table) = read_toml_table(path)? else {
        return Ok(None);
    };

    let Some(workspace) = table.get("workspace") else {
        return Ok(None);
    };

    let workspace_table = workspace.as_table().ok_or_else(|| {
        LpmError::Config(format!(
            "{}: `workspace` must be a TOML table when present",
            path.display()
        ))
    })?;

    let Some(value) = workspace_table.get("changed-files-ignore-pattern") else {
        return Ok(None);
    };

    parse_changed_files_ignore_patterns(path, PROJECT_KEY, value).map(Some)
}

fn read_project_test_patterns_from_file(path: &Path) -> Result<Option<Vec<String>>, LpmError> {
    let Some(table) = read_toml_table(path)? else {
        return Ok(None);
    };

    let Some(workspace) = table.get("workspace") else {
        return Ok(None);
    };

    let workspace_table = workspace.as_table().ok_or_else(|| {
        LpmError::Config(format!(
            "{}: `workspace` must be a TOML table when present",
            path.display()
        ))
    })?;

    let Some(value) = workspace_table.get("test-pattern") else {
        return Ok(None);
    };

    parse_changed_files_ignore_patterns(path, TEST_PATTERN_PROJECT_KEY, value).map(Some)
}

fn read_toml_table(path: &Path) -> Result<Option<toml::map::Map<String, toml::Value>>, LpmError> {
    let raw = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };
    let parsed: toml::Value = toml::from_str(&raw)
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;

    match parsed {
        toml::Value::Table(table) => Ok(Some(table)),
        _ => Err(LpmError::Config(format!(
            "{} must be a TOML table at the top level",
            path.display()
        ))),
    }
}

fn parse_changed_files_ignore_patterns(
    path: &Path,
    key: &str,
    value: &toml::Value,
) -> Result<Vec<String>, LpmError> {
    match value {
        toml::Value::String(pattern) => Ok(vec![pattern.clone()]),
        toml::Value::Array(values) => values
            .iter()
            .map(|value| {
                value.as_str().map(str::to_string).ok_or_else(|| {
                    LpmError::Config(format!(
                        "{}: `{key}` entries must be strings, got {value}",
                        path.display()
                    ))
                })
            })
            .collect(),
        _ => Err(LpmError::Config(format!(
            "{}: `{key}` must be a string or an array of strings, got {value}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn project_config_accepts_string_pattern() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[workspace]\nchanged-files-ignore-pattern = \"**/README.md\"\n",
        )
        .unwrap();

        let patterns = resolve_changed_files_ignore_patterns(dir.path(), &[]).unwrap();

        assert_eq!(patterns, vec!["**/README.md"]);
    }

    #[test]
    fn project_config_accepts_pattern_array() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[workspace]\nchanged-files-ignore-pattern = [\"**/README.md\", \"docs/**\"]\n",
        )
        .unwrap();

        let patterns = resolve_changed_files_ignore_patterns(dir.path(), &[]).unwrap();

        assert_eq!(patterns, vec!["**/README.md", "docs/**"]);
    }

    #[test]
    fn cli_patterns_append_to_project_config() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[workspace]\nchanged-files-ignore-pattern = \"**/README.md\"\n",
        )
        .unwrap();
        let cli_patterns = vec!["docs/**".to_string()];

        let patterns = resolve_changed_files_ignore_patterns(dir.path(), &cli_patterns).unwrap();

        assert_eq!(patterns, vec!["**/README.md", "docs/**"]);
    }

    #[test]
    fn project_config_rejects_non_string_entries() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[workspace]\nchanged-files-ignore-pattern = [\"**/README.md\", 1]\n",
        )
        .unwrap();

        let err = resolve_changed_files_ignore_patterns(dir.path(), &[])
            .unwrap_err()
            .to_string();

        assert!(
            err.contains(PROJECT_KEY),
            "error should name the invalid key: {err}"
        );
    }

    #[test]
    fn project_config_accepts_test_pattern_array() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[workspace]\ntest-pattern = [\"**/*.test.js\", \"**/*.spec.js\"]\n",
        )
        .unwrap();

        let patterns = resolve_test_patterns(dir.path(), &[]).unwrap();

        assert_eq!(patterns, vec!["**/*.test.js", "**/*.spec.js"]);
    }

    #[test]
    fn cli_test_patterns_append_to_project_config() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[workspace]\ntest-pattern = \"**/*.test.js\"\n",
        )
        .unwrap();
        let cli_patterns = vec!["**/*.spec.js".to_string()];

        let patterns = resolve_test_patterns(dir.path(), &cli_patterns).unwrap();

        assert_eq!(patterns, vec!["**/*.test.js", "**/*.spec.js"]);
    }

    #[test]
    fn looks_like_bare_name_classifies_correctly() {
        assert!(looks_like_bare_name("core"));
        assert!(looks_like_bare_name("@scope/foo"));
        assert!(looks_like_bare_name("foo-bar.baz"));

        assert!(!looks_like_bare_name("*"));
        assert!(!looks_like_bare_name("foo-*"));
        assert!(!looks_like_bare_name("@ui/*"));
        assert!(!looks_like_bare_name("foo?"));

        assert!(!looks_like_bare_name("./packages/foo"));
        assert!(!looks_like_bare_name("../sibling"));
        assert!(!looks_like_bare_name("{./apps/web}"));

        assert!(!looks_like_bare_name("[main]"));

        assert!(!looks_like_bare_name("!foo"));
        assert!(!looks_like_bare_name("foo..."));
        assert!(!looks_like_bare_name("...foo"));

        assert!(!looks_like_bare_name(""));
        assert!(!looks_like_bare_name("   "));
    }
}
