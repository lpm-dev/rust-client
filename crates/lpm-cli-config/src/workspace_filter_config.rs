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

/// Format the no-match hint when a filter set returns no matches.
pub fn format_no_match_hint(raw_filters: &[String]) -> Option<String> {
    format_no_match_hint_with_root(raw_filters, None)
}

/// Format the no-match hint when a filter set returns no matches, also
/// detecting when a positive exact filter equals the workspace root's package
/// name so callers receive a direct explanation instead of partial-match advice.
pub fn format_no_match_hint_with_root(
    raw_filters: &[String],
    workspace_root_name: Option<&str>,
) -> Option<String> {
    let root_name = workspace_root_name
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let matched_root = root_name.filter(|root| {
        raw_filters
            .iter()
            .any(|raw| looks_like_bare_name(raw) && raw.trim() == *root)
    });

    let suggestions: Vec<String> = raw_filters
        .iter()
        .filter(|raw| {
            looks_like_bare_name(raw) && matched_root.is_none_or(|root| raw.trim() != root)
        })
        .map(|raw| {
            if raw.starts_with('@') {
                let scope_prefix = raw.split('/').next().unwrap_or(raw);
                format!(
                    "    {raw:?}  →  use {0:?} (any name containing '{raw}')  or  {1:?} (all packages in '{scope_prefix}')",
                    format!("*{raw}*"),
                    format!("{scope_prefix}/*"),
                )
            } else {
                format!(
                    "    {raw:?}  →  use {0:?} (any name containing '{raw}')  or  {1:?} (suffix-after-scope)",
                    format!("*{raw}*"),
                    format!("*/{raw}"),
                )
            }
        })
        .collect();

    let mut sections = Vec::new();
    if let Some(root) = matched_root {
        let safe_root = lpm_common::sanitize_terminal_inline(root);
        sections.push(format!(
            "The workspace root package \"{safe_root}\" is not selectable via `--filter`.\n\
             Run the command at the workspace root without `--filter` instead."
        ));
    }
    if !suggestions.is_empty() {
        sections.push(format!(
            "Filter patterns match package names exactly. For partial matches, use globs:\n\n\
             {}\n\n\
             See `lpm filter --help` for the full filter grammar.",
            suggestions.join("\n")
        ));
    }

    if sections.is_empty() {
        None
    } else {
        Some(sections.join("\n\n"))
    }
}

pub fn format_no_match_hint_for_sets(filters: &[String], filter_prod: &[String]) -> Option<String> {
    format_no_match_hint_for_sets_with_root(filters, filter_prod, None)
}

pub fn format_no_match_hint_for_sets_with_root(
    filters: &[String],
    filter_prod: &[String],
    workspace_root_name: Option<&str>,
) -> Option<String> {
    if filter_prod.is_empty() {
        return format_no_match_hint_with_root(filters, workspace_root_name);
    }

    let mut combined = Vec::with_capacity(filters.len() + filter_prod.len());
    combined.extend_from_slice(filters);
    combined.extend_from_slice(filter_prod);
    format_no_match_hint_with_root(&combined, workspace_root_name)
}

fn looks_like_bare_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_bare_relative_path = !trimmed.starts_with('@')
        && trimmed
            .split_once('/')
            .is_some_and(|(first, _)| !first.is_empty());
    !is_bare_relative_path
        && !trimmed.contains('*')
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
    let Some(table) = crate::project_config::load_project_toml_table(path)? else {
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
    let Some(table) = crate::project_config::load_project_toml_table(path)? else {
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
        assert!(!looks_like_bare_name("apps/web"));
    }

    #[test]
    fn filter_naming_the_workspace_root_says_the_root_is_not_selectable() {
        let hint = format_no_match_hint_with_root(&["root".to_string()], Some("root"))
            .expect("root filter must emit a hint");
        assert!(
            hint.contains("workspace root") && hint.contains("not selectable"),
            "hint must explain root is not selectable via --filter: {hint}"
        );
        assert!(
            hint.contains("without `--filter`"),
            "hint must tell user to run at the workspace root: {hint}"
        );
        assert!(
            !hint.contains("partial matches"),
            "exact root-name match should not give partial-match glob advice: {hint}"
        );

        let excluded = format_no_match_hint_with_root(&["!root".to_string()], Some("root"));
        assert!(
            excluded.is_none(),
            "negated root filter is not a positive exact filter"
        );

        let malicious = "root\x1b[31m-evil";
        let sanitized = format_no_match_hint_with_root(&[malicious.to_string()], Some(malicious))
            .expect("malicious root filter must still emit sanitized hint");
        assert!(
            !sanitized.contains('\x1b'),
            "terminal control characters must be sanitized from root hint: {sanitized:?}"
        );
    }

    #[test]
    fn scoped_bare_filter_hint_does_not_suggest_invalid_star_slash_at_scope() {
        let hint = format_no_match_hint(&["@acme/wbe".to_string()]).expect("expected hint");
        assert!(
            !hint.contains("*/@acme/wbe"),
            "must not suggest invalid scoped glob: {hint}"
        );
        assert!(
            hint.contains("@acme/*"),
            "should suggest scope glob: {hint}"
        );
    }
}
