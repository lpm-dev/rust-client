//! Environment inheritance resolution.
//!
//! Resolves environment file chains from `lpm.json` `environments` config.
//! Each environment can extend another, forming an inheritance chain.
//!
//! Example:
//! ```json
//! {
//!   "environments": {
//!     "base": ".env",
//!     "development": { "extends": "base", "file": ".env.development" },
//!     "staging": { "extends": "base", "file": ".env.staging" },
//!     "preview": { "extends": "staging" },
//!     "production": { "extends": "base", "file": ".env.production" }
//!   }
//! }
//! ```
//!
//! Resolution for `preview`: base (.env) → staging (.env.staging) → preview (no file, inherits all)

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Named environment definitions with optional inheritance.
///
/// Deserialized from `lpm.json`:
/// ```json
/// { "environments": { "staging": { "extends": "base", "file": ".env.staging" } } }
/// ```
#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
pub struct EnvironmentsConfig {
    #[serde(flatten)]
    pub envs: HashMap<String, EnvDefinition>,
}

impl<'de> Deserialize<'de> for EnvironmentsConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        HashMap::<String, EnvDefinition>::deserialize(deserializer).map(|envs| Self { envs })
    }
}

/// A single environment definition — either a file path string or a structured object.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum EnvDefinition {
    /// Simple: just a file path (e.g., `"base": ".env"`)
    File(String),
    /// Structured: with optional extends and file
    Structured(StructuredEnvDefinition),
}

#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct StructuredEnvDefinition {
    /// Parent environment to inherit from.
    #[serde(default)]
    extends: Option<String>,
    /// The .env file for this environment (optional — may inherit everything).
    #[serde(default)]
    file: Option<String>,
}

fn visit_structured_env_map<'de, A>(mut access: A) -> Result<StructuredEnvDefinition, A::Error>
where
    A: MapAccess<'de>,
{
    const KNOWN: &[&str] = &["extends", "file"];
    let mut extends: Option<Option<String>> = None;
    let mut file: Option<Option<String>> = None;
    while let Some(key) = access.next_key::<String>()? {
        match key.as_str() {
            "extends" => {
                if extends.is_some() {
                    return Err(de::Error::duplicate_field("extends"));
                }
                extends = Some(access.next_value()?);
            }
            "file" => {
                if file.is_some() {
                    return Err(de::Error::duplicate_field("file"));
                }
                file = Some(access.next_value()?);
            }
            other if other.starts_with("x-") => {
                let _: IgnoredAny = access.next_value()?;
            }
            other => {
                return Err(de::Error::custom(crate::format_unknown_key_serde_error(
                    other, KNOWN,
                )));
            }
        }
    }
    Ok(StructuredEnvDefinition {
        extends: extends.flatten(),
        file: file.flatten(),
    })
}

impl<'de> Deserialize<'de> for StructuredEnvDefinition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StructuredVisitor;

        impl<'de> Visitor<'de> for StructuredVisitor {
            type Value = StructuredEnvDefinition;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an environment definition object")
            }

            fn visit_map<A>(self, access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                visit_structured_env_map(access)
            }
        }

        deserializer.deserialize_map(StructuredVisitor)
    }
}

impl<'de> Deserialize<'de> for EnvDefinition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvDefinitionVisitor;

        impl<'de> Visitor<'de> for EnvDefinitionVisitor {
            type Value = EnvDefinition;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a .env file path string or an environment definition object")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(EnvDefinition::File(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(EnvDefinition::File(value))
            }

            fn visit_map<A>(self, access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                visit_structured_env_map(access).map(EnvDefinition::Structured)
            }
        }

        deserializer.deserialize_any(EnvDefinitionVisitor)
    }
}

impl EnvDefinition {
    /// Get the file path for this environment (if any).
    pub fn file(&self) -> Option<&str> {
        match self {
            EnvDefinition::File(f) => Some(f.as_str()),
            EnvDefinition::Structured(definition) => definition.file.as_deref(),
        }
    }

    /// Get the parent environment name (if any).
    pub fn extends(&self) -> Option<&str> {
        match self {
            EnvDefinition::File(_) => None,
            EnvDefinition::Structured(definition) => definition.extends.as_deref(),
        }
    }
}

/// Resolve the inheritance chain for a named environment.
///
/// Returns a list of `.env` file paths to load, in order (base first, most specific last).
/// Later files override earlier ones.
///
/// # Errors
///
/// Returns `Err` if:
/// - The environment name is not found in the config
/// - A circular inheritance chain is detected
/// - An `extends` references a non-existent environment
pub fn resolve_chain(config: &EnvironmentsConfig, env_name: &str) -> Result<Vec<String>, String> {
    let mut path = Vec::new();
    let mut visited = HashSet::new();
    let mut current = env_name;
    loop {
        if !visited.insert(current) {
            let names: Vec<&str> = path.iter().map(|(name, _)| *name).collect();
            return Err(format!(
                "circular environment inheritance: {} → {current}",
                names.join(" → ")
            ));
        }
        let definition = config
            .envs
            .get(current)
            .ok_or_else(|| format!("environment '{current}' not found in lpm.json environments"))?;
        path.push((current, definition));
        match definition.extends() {
            Some(parent) => current = parent,
            None => break,
        }
    }

    let mut chain = Vec::with_capacity(path.len());
    for (name, definition) in path.into_iter().rev() {
        if let Some(file) = definition.file() {
            validate_env_file_path(name, file)?;
            chain.push(file.to_owned());
        }
    }
    Ok(chain)
}

/// Reject `lpm.json` environment file paths that would escape the
/// project root. Absolute paths and `..` segments are refused; the
/// caller resolves the remaining (project-relative) path via
/// `project_dir.join(...)`.
///
/// A hostile `lpm.json` like
/// `{"environments":{"prod":{"file":"../.env"}}}` would otherwise let
/// `lpm run --env`, `lpm env print --ci`, or `lpm dev` load
/// dotenv contents from outside the repo and emit / inject them
/// into the child process or generated env files. Containment lives
/// at the manifest boundary so every downstream consumer
/// (`dotenv.rs`, `script.rs`, CLI emitters) gets the same guarantee.
pub fn validate_env_file_path(env_name: &str, file: &str) -> Result<(), String> {
    if file.is_empty() {
        return Err(format!(
            "environment '{env_name}' has an empty file path in lpm.json"
        ));
    }
    let p = std::path::Path::new(file);
    if p.has_root()
        || p.components()
            .any(|component| matches!(component, std::path::Component::Prefix(_)))
    {
        return Err(format!(
            "environment '{env_name}' file path '{file}' is absolute; must be relative to the project root"
        ));
    }
    // Reject any `..` component (textual — caller still joins to
    // project_dir, but symlink-following is left to consumers).
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "environment '{env_name}' file path '{file}' contains '..'; paths must stay inside the project root"
        ));
    }
    Ok(())
}

/// List all environment names defined in the config.
pub fn list_environments(config: &EnvironmentsConfig) -> Vec<&str> {
    let mut names: Vec<&str> = config.envs.keys().map(|k| k.as_str()).collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from_json(json: &str) -> EnvironmentsConfig {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn long_inheritance_chains_report_missing_parents_and_cycles() {
        let mut envs = HashMap::with_capacity(10001);
        for i in 0..10000 {
            envs.insert(
                format!("e{i}"),
                EnvDefinition::Structured(StructuredEnvDefinition {
                    extends: Some(format!("e{}", i + 1)),
                    file: None,
                }),
            );
        }
        let mut config = EnvironmentsConfig { envs };
        let error = resolve_chain(&config, "e0").unwrap_err();
        assert!(error.contains("environment 'e10000' not found"), "{error}");
        config.envs.insert(
            "e10000".to_owned(),
            EnvDefinition::Structured(StructuredEnvDefinition {
                extends: Some("e9999".to_owned()),
                file: None,
            }),
        );
        let error = resolve_chain(&config, "e0").unwrap_err();
        assert!(error.starts_with("circular environment inheritance: e0 → e1"));
        assert!(error.ends_with("e9999 → e10000 → e9999"));
    }

    #[test]
    fn simple_file_definition() {
        let config = config_from_json(r#"{"base": ".env"}"#);
        let chain = resolve_chain(&config, "base").unwrap();
        assert_eq!(chain, vec![".env"]);
    }

    #[test]
    fn structured_definition_with_file() {
        let config =
            config_from_json(r#"{"development": {"extends": null, "file": ".env.development"}}"#);
        let chain = resolve_chain(&config, "development").unwrap();
        assert_eq!(chain, vec![".env.development"]);
    }

    #[test]
    fn single_level_inheritance() {
        let config = config_from_json(
            r#"{
                "base": ".env",
                "development": {"extends": "base", "file": ".env.development"}
            }"#,
        );
        let chain = resolve_chain(&config, "development").unwrap();
        assert_eq!(chain, vec![".env", ".env.development"]);
    }

    #[test]
    fn multi_level_inheritance() {
        let config = config_from_json(
            r#"{
                "base": ".env",
                "staging": {"extends": "base", "file": ".env.staging"},
                "preview": {"extends": "staging"}
            }"#,
        );
        let chain = resolve_chain(&config, "preview").unwrap();
        // base (.env) → staging (.env.staging) → preview (no file)
        assert_eq!(chain, vec![".env", ".env.staging"]);
    }

    #[test]
    fn full_example_from_spec() {
        let config = config_from_json(
            r#"{
                "base": ".env",
                "development": {"extends": "base", "file": ".env.development"},
                "staging": {"extends": "base", "file": ".env.staging"},
                "preview": {"extends": "staging"},
                "production": {"extends": "base", "file": ".env.production"}
            }"#,
        );

        // development: base → development
        assert_eq!(
            resolve_chain(&config, "development").unwrap(),
            vec![".env", ".env.development"]
        );

        // staging: base → staging
        assert_eq!(
            resolve_chain(&config, "staging").unwrap(),
            vec![".env", ".env.staging"]
        );

        // preview: base → staging → (preview has no file)
        assert_eq!(
            resolve_chain(&config, "preview").unwrap(),
            vec![".env", ".env.staging"]
        );

        // production: base → production
        assert_eq!(
            resolve_chain(&config, "production").unwrap(),
            vec![".env", ".env.production"]
        );

        // base: just .env
        assert_eq!(resolve_chain(&config, "base").unwrap(), vec![".env"]);
    }

    #[test]
    fn circular_inheritance_detected() {
        let config = config_from_json(
            r#"{
                "a": {"extends": "b"},
                "b": {"extends": "a"}
            }"#,
        );
        let err = resolve_chain(&config, "a").unwrap_err();
        assert!(err.contains("circular"), "error: {err}");
    }

    #[test]
    fn self_referencing_detected() {
        let config = config_from_json(r#"{"loop": {"extends": "loop"}}"#);
        let err = resolve_chain(&config, "loop").unwrap_err();
        assert!(err.contains("circular"), "error: {err}");
    }

    #[test]
    fn missing_parent_detected() {
        let config =
            config_from_json(r#"{"child": {"extends": "nonexistent", "file": ".env.child"}}"#);
        let err = resolve_chain(&config, "child").unwrap_err();
        assert!(err.contains("not found"), "error: {err}");
    }

    #[test]
    fn missing_environment_detected() {
        let config = config_from_json(r#"{"base": ".env"}"#);
        let err = resolve_chain(&config, "nonexistent").unwrap_err();
        assert!(err.contains("not found"), "error: {err}");
    }

    #[test]
    fn three_level_chain() {
        let config = config_from_json(
            r#"{
                "base": ".env",
                "mid": {"extends": "base", "file": ".env.mid"},
                "leaf": {"extends": "mid", "file": ".env.leaf"}
            }"#,
        );
        let chain = resolve_chain(&config, "leaf").unwrap();
        assert_eq!(chain, vec![".env", ".env.mid", ".env.leaf"]);
    }

    #[test]
    fn list_environments_sorted() {
        let config = config_from_json(
            r#"{"production": ".env.prod", "base": ".env", "staging": ".env.staging"}"#,
        );
        let names = list_environments(&config);
        assert_eq!(names, vec!["base", "production", "staging"]);
    }

    #[test]
    fn rejects_parent_dir_escape_in_env_file_path() {
        let config = config_from_json(r#"{"prod": {"file": "../.env"}}"#);
        let err = resolve_chain(&config, "prod").expect_err("must reject `..` segment");
        assert!(
            err.contains("..") && err.contains("project root"),
            "expected escape error, got: {err}"
        );
    }

    #[test]
    fn rejects_absolute_env_file_path() {
        let config = config_from_json(r#"{"prod": {"file": "/etc/passwd"}}"#);
        let err = resolve_chain(&config, "prod").expect_err("must reject absolute path");
        assert!(
            err.contains("absolute"),
            "expected absolute-path error, got: {err}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn rejects_absolute_env_file_path_windows() {
        let config = config_from_json(r#"{"prod": {"file": "C:/Windows/system32/config/SAM"}}"#);
        let err = resolve_chain(&config, "prod").expect_err("must reject windows absolute path");
        assert!(err.contains("absolute"));
    }

    /// Nested `..` in the middle of the path is also caught — not just
    /// leading `../`.
    #[test]
    fn rejects_nested_parent_dir_segment() {
        let config = config_from_json(r#"{"prod": {"file": "subdir/../../etc/.env"}}"#);
        let err = resolve_chain(&config, "prod").expect_err("must reject nested `..`");
        assert!(err.contains(".."));
    }

    /// Legitimate relative paths still resolve fine.
    #[test]
    fn accepts_safe_relative_env_file_path() {
        let config = config_from_json(r#"{"prod": {"file": "config/.env.prod"}}"#);
        let chain = resolve_chain(&config, "prod").expect("safe relative path must succeed");
        assert_eq!(chain, vec!["config/.env.prod"]);
    }

    #[test]
    fn structured_without_file_or_extends() {
        let config = config_from_json(r#"{"empty": {"extends": null}}"#);
        let chain = resolve_chain(&config, "empty").unwrap();
        assert!(chain.is_empty(), "no files in chain");
    }

    #[test]
    fn env_definition_accessors() {
        let file_def: EnvDefinition = serde_json::from_str(r#"".env""#).unwrap();
        assert_eq!(file_def.file(), Some(".env"));
        assert_eq!(file_def.extends(), None);

        let struct_def: EnvDefinition =
            serde_json::from_str(r#"{"extends": "base", "file": ".env.dev"}"#).unwrap();
        assert_eq!(struct_def.file(), Some(".env.dev"));
        assert_eq!(struct_def.extends(), Some("base"));

        let no_file: EnvDefinition = serde_json::from_str(r#"{"extends": "staging"}"#).unwrap();
        assert_eq!(no_file.file(), None);
        assert_eq!(no_file.extends(), Some("staging"));
    }
}
