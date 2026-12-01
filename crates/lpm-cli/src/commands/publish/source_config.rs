//! The lpm.config.json checks `lpm publish` runs on the files it would
//! upload, so a source package that would trip `lpm add` never ships.

use crate::commands::publish_common::TarballFile;
use lpm_common::LpmError;
use std::collections::BTreeSet;

/// The largest lpm.config.json LPM.dev Registry accepts, as compact JSON.
const MAX_CONFIG_BYTES: usize = 128 * 1024;
/// The largest template file read for its tokens, as `lpm add` reads one.
const MAX_TEMPLATE_BYTES: u64 = 64 * 1024 * 1024;

/// Checks a package's lpm.config.json against the files it ships, reading
/// its template rules' files from `source_dir`. Returns the warnings, or an
/// error that lists every problem `lpm add` would stop on, and with
/// `registry_limits`, every limit LPM.dev Registry would refuse.
pub(crate) fn check_source_config(
    document: &serde_json::Value,
    files: &[TarballFile],
    source_dir: &cap_std::fs::Dir,
    registry_limits: bool,
) -> Result<Vec<String>, LpmError> {
    let config = lpm_source_config::SourceConfig::from_validated(document.clone())?;
    let paths: BTreeSet<String> = files.iter().map(|file| file.path.clone()).collect();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let compact = serde_json::to_vec(document).map_or(0, |bytes| bytes.len());
    if registry_limits && compact > MAX_CONFIG_BYTES {
        errors.push(format!(
            "lpm.config.json is larger than the {} KiB LPM.dev accepts",
            MAX_CONFIG_BYTES / 1024
        ));
    }
    let read_text = |path: &str| {
        let path = std::path::Path::new(path);
        super::prepare::read_optional_publish_text(source_dir, path, path, MAX_TEMPLATE_BYTES)
            .ok()
            .flatten()
    };
    for problem in
        lpm_source_config::check(&config, &paths, dependency_name, read_text, registry_limits)
    {
        match problem.severity {
            lpm_source_config::Severity::Error => errors.push(problem.message),
            lpm_source_config::Severity::Warning => warnings.push(problem.message),
        }
    }
    if errors.is_empty() {
        return Ok(warnings);
    }
    let mut message = String::from("lpm.config.json can't be published as it is:");
    for error in &errors {
        message.push_str("\n  - ");
        message.push_str(&lpm_common::sanitize_terminal_inline(error));
    }
    Err(LpmError::SourcePackage(message))
}

/// The package a dependency specification names, read as `lpm add` reads it.
fn dependency_name(spec: &str) -> Result<String, String> {
    let (name, intent) =
        crate::save_spec::parse_save_intent(spec).map_err(|error| match error {
            crate::save_spec::SaveIntentError::Name(error) => error.to_string(),
            crate::save_spec::SaveIntentError::VersionToken(reason) => {
                format!("'{spec}': {reason}")
            }
        })?;
    if matches!(intent, crate::save_spec::UserSaveIntent::Workspace(_)) {
        return Err(format!(
            "'{spec}' is a workspace: selector, and a source package's dependencies must come from a registry"
        ));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn empty_dir() -> (tempfile::TempDir, cap_std::fs::Dir) {
        let dir = tempfile::tempdir().unwrap();
        let opened =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        (dir, opened)
    }

    fn files(paths: &[&str]) -> Vec<TarballFile> {
        paths
            .iter()
            .map(|path| TarballFile {
                path: path.to_string(),
                size: 1,
            })
            .collect()
    }

    #[test]
    fn every_problem_is_listed_in_one_error() {
        let error = check_source_config(
            &json!({
                "configSchema": {"tests": {"type": "boolean", "default": false}},
                "files": [
                    {"src": "missing.ts"},
                    {"src": "a.ts", "condition": {"tests": true}, "devDependencies": ["vitest@catalog:"]}
                ]
            }),
            &files(&["a.ts"]),
            &empty_dir().1,
            true,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("lpm.config.json can't be published as it is:"),
            "{error}"
        );
        assert!(
            error.contains("\n  - files[0].src 'missing.ts' names no file in the package"),
            "{error}"
        );
        assert!(error.contains("\n  - files[1] has a condition"), "{error}");
        assert!(
            error.contains(
                "\n  - files[1].devDependencies: 'vitest@catalog:': catalog references are not accepted"
            ),
            "{error}"
        );
        assert_eq!(error.matches("\n  - ").count(), 3, "{error}");
    }

    #[test]
    fn a_consistent_config_returns_its_warnings() {
        let warnings = check_source_config(
            &json!({
                "configSchema": {"note": {"type": "string"}},
                "files": [{"src": "a.ts"}],
                "dependencies": {"note": {"x": ["clsx@^2"]}}
            }),
            &files(&["a.ts"]),
            &empty_dir().1,
            true,
        )
        .unwrap();

        assert_eq!(
            warnings,
            [
                "'note' has no default, and older lpm versions read an unanswered 'note' differently; a default makes every version deliver the same files"
            ]
        );
    }
}
