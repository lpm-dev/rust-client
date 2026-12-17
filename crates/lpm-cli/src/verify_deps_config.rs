use std::path::Path;

use lpm_common::LpmError;
use lpm_workspace::PackageJson;

use crate::commands::config::GlobalConfig;

pub(crate) const VERIFY_DEPS_BEFORE_RUN_KEY: &str = "verify-deps-before-run";
pub(crate) const VERIFY_DEPS_BEFORE_RUN_ENV: &str = "LPM_VERIFY_DEPS_BEFORE_RUN";
pub(crate) const VERIFY_DEPS_BEFORE_RUN_JSON_KEY: &str = "verifyDepsBeforeRun";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyDepsMode {
    Off,
    Warn,
    Error,
    Prompt,
    Install,
}

impl VerifyDepsMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Prompt => "prompt",
            Self::Install => "install",
        }
    }

    pub(crate) fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "false" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "prompt" => Some(Self::Prompt),
            "install" => Some(Self::Install),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyDepsCommand {
    Run,
    Exec,
    Test,
    Bench,
    Dev,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyDepsSource {
    Env,
    ProjectPackageJson,
    WorkspacePackageJson,
    PnpmWorkspaceYaml,
    GlobalConfig,
}

fn invalid_verify_deps_value(source: &str) -> LpmError {
    LpmError::Config(format!(
        "invalid `{VERIFY_DEPS_BEFORE_RUN_KEY}` in {source}: expected off, false, warn, error, prompt, or install"
    ))
}

pub(crate) fn parse_verify_deps_json_value(
    value: &serde_json::Value,
    source: &str,
) -> Result<VerifyDepsMode, LpmError> {
    match value {
        serde_json::Value::Bool(false) => Ok(VerifyDepsMode::Off),
        serde_json::Value::String(raw) => {
            VerifyDepsMode::parse_str(raw).ok_or_else(|| invalid_verify_deps_value(source))
        }
        _ => Err(invalid_verify_deps_value(source)),
    }
}

pub(crate) fn parse_verify_deps_toml_value(
    value: &toml::Value,
    source: &str,
) -> Result<VerifyDepsMode, LpmError> {
    match value {
        toml::Value::Boolean(false) => Ok(VerifyDepsMode::Off),
        toml::Value::String(raw) => {
            VerifyDepsMode::parse_str(raw).ok_or_else(|| invalid_verify_deps_value(source))
        }
        _ => Err(invalid_verify_deps_value(source)),
    }
}

pub(crate) fn read_verify_deps_env() -> Result<Option<VerifyDepsMode>, LpmError> {
    let Some(raw) = std::env::var_os(VERIFY_DEPS_BEFORE_RUN_ENV) else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .ok_or_else(|| invalid_verify_deps_value(VERIFY_DEPS_BEFORE_RUN_ENV))?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    VerifyDepsMode::parse_str(text)
        .map(Some)
        .ok_or_else(|| invalid_verify_deps_value(VERIFY_DEPS_BEFORE_RUN_ENV))
}

pub(crate) fn read_verify_deps_from_table(
    table: &toml::Table,
    source_path: &Path,
) -> Result<Option<VerifyDepsMode>, LpmError> {
    let Some(value) = table.get(VERIFY_DEPS_BEFORE_RUN_KEY) else {
        return Ok(None);
    };
    parse_verify_deps_toml_value(value, &source_path.display().to_string()).map(Some)
}

pub(crate) fn resolve_configured_verify_deps_mode_without_global(
    project_dir: &Path,
    project_package: Option<&PackageJson>,
    workspace_root: Option<&Path>,
) -> Result<Option<(VerifyDepsMode, VerifyDepsSource)>, LpmError> {
    if let Some(mode) = read_verify_deps_env()? {
        return Ok(Some((mode, VerifyDepsSource::Env)));
    }

    if let Some(value) = project_package
        .and_then(|pkg| pkg.lpm.as_ref())
        .and_then(|lpm| lpm.verify_deps_before_run.as_ref())
    {
        let mode = parse_verify_deps_json_value(
            value,
            &format!("package.json > lpm.{VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        )?;
        return Ok(Some((mode, VerifyDepsSource::ProjectPackageJson)));
    }

    if let Some(ws_root) = workspace_root
        && !lpm_workspace::is_same_directory(project_dir, ws_root)
    {
        let ws_pkg_path = ws_root.join("package.json");
        if ws_pkg_path.is_file() {
            let ws_pkg = lpm_workspace::read_package_json(&ws_pkg_path)
                .map_err(|error| LpmError::PackageJson(error.to_string()))?;
            if let Some(value) = ws_pkg
                .lpm
                .as_ref()
                .and_then(|lpm| lpm.verify_deps_before_run.as_ref())
            {
                let mode = parse_verify_deps_json_value(
                    value,
                    &format!("workspace package.json > lpm.{VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
                )?;
                return Ok(Some((mode, VerifyDepsSource::WorkspacePackageJson)));
            }
        }
    }

    let yaml_root = workspace_root.unwrap_or(project_dir);
    if let Some(value) = lpm_workspace::read_pnpm_workspace_verify_deps_before_run(yaml_root)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
    {
        let mode = parse_verify_deps_json_value(
            &value,
            &format!("pnpm-workspace.yaml > {VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        )?;
        return Ok(Some((mode, VerifyDepsSource::PnpmWorkspaceYaml)));
    }

    Ok(None)
}

pub(crate) fn resolve_configured_verify_deps_mode(
    project_dir: &Path,
    project_package: Option<&PackageJson>,
    workspace_root: Option<&Path>,
    global: Option<&GlobalConfig>,
) -> Result<Option<(VerifyDepsMode, VerifyDepsSource)>, LpmError> {
    if let Some(found) = resolve_configured_verify_deps_mode_without_global(
        project_dir,
        project_package,
        workspace_root,
    )? {
        return Ok(Some(found));
    }

    let loaded_global;
    let global_cfg = match global {
        Some(cfg) => cfg,
        None => {
            loaded_global = GlobalConfig::load_checked()?;
            &loaded_global
        }
    };
    let global_path = lpm_common::LpmRoot::from_env()?.root().join("config.toml");
    if let Some(mode) = read_verify_deps_from_table(global_cfg.table(), &global_path)? {
        return Ok(Some((mode, VerifyDepsSource::GlobalConfig)));
    }

    Ok(None)
}

pub(crate) fn default_verify_deps_mode(
    command: VerifyDepsCommand,
    lpm_managed_hint: bool,
) -> VerifyDepsMode {
    match command {
        VerifyDepsCommand::Dev => VerifyDepsMode::Install,
        VerifyDepsCommand::Run
        | VerifyDepsCommand::Exec
        | VerifyDepsCommand::Test
        | VerifyDepsCommand::Bench => {
            if lpm_managed_hint {
                VerifyDepsMode::Warn
            } else {
                VerifyDepsMode::Off
            }
        }
    }
}

pub(crate) fn resolve_effective_verify_deps_mode(
    command: VerifyDepsCommand,
    no_verify_deps: bool,
    project_dir: &Path,
    project_package: Option<&PackageJson>,
    workspace_root: Option<&Path>,
    global: Option<&GlobalConfig>,
    lpm_managed_hint: bool,
) -> Result<VerifyDepsMode, LpmError> {
    if no_verify_deps {
        return Ok(VerifyDepsMode::Off);
    }

    if let Some((mode, _)) =
        resolve_configured_verify_deps_mode(project_dir, project_package, workspace_root, global)?
    {
        return Ok(mode);
    }

    Ok(match command {
        VerifyDepsCommand::Dev => VerifyDepsMode::Install,
        VerifyDepsCommand::Run
        | VerifyDepsCommand::Exec
        | VerifyDepsCommand::Test
        | VerifyDepsCommand::Bench => {
            if lpm_managed_hint {
                VerifyDepsMode::Warn
            } else {
                VerifyDepsMode::Off
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;
    use std::ffi::OsString;
    use tempfile::TempDir;

    #[test]
    fn parse_verify_deps_mode_accepts_all_canonical_values_and_false() {
        assert_eq!(VerifyDepsMode::parse_str("off"), Some(VerifyDepsMode::Off));
        assert_eq!(
            VerifyDepsMode::parse_str("false"),
            Some(VerifyDepsMode::Off)
        );
        assert_eq!(
            VerifyDepsMode::parse_str(" WARN "),
            Some(VerifyDepsMode::Warn)
        );
        assert_eq!(
            VerifyDepsMode::parse_str("error"),
            Some(VerifyDepsMode::Error)
        );
        assert_eq!(
            VerifyDepsMode::parse_str("prompt"),
            Some(VerifyDepsMode::Prompt)
        );
        assert_eq!(
            VerifyDepsMode::parse_str("install"),
            Some(VerifyDepsMode::Install)
        );
        assert_eq!(VerifyDepsMode::parse_str("true"), None);
        assert_eq!(VerifyDepsMode::parse_str("yes"), None);
        assert_eq!(VerifyDepsMode::parse_str("auto"), None);
        assert_eq!(VerifyDepsMode::parse_str(""), None);
    }

    #[test]
    fn parse_verify_deps_json_value_rejects_true_null_and_numbers() {
        assert_eq!(
            parse_verify_deps_json_value(&serde_json::json!(false), "test").unwrap(),
            VerifyDepsMode::Off
        );
        assert_eq!(
            parse_verify_deps_json_value(&serde_json::json!("error"), "test").unwrap(),
            VerifyDepsMode::Error
        );
        assert!(parse_verify_deps_json_value(&serde_json::json!(true), "test").is_err());
        assert!(parse_verify_deps_json_value(&serde_json::json!(null), "test").is_err());
        assert!(parse_verify_deps_json_value(&serde_json::json!(1), "test").is_err());
    }

    #[test]
    fn verify_deps_precedence_respects_project_workspace_yaml_global_and_defaults() {
        let dir = TempDir::new().unwrap();
        let ws_root = dir.path();
        let member = ws_root.join("packages/app");
        std::fs::create_dir_all(&member).unwrap();

        std::fs::write(
            ws_root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nverifyDepsBeforeRun: prompt\n",
        )
        .unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name": "root", "private": true}"#,
        )
        .unwrap();
        std::fs::write(member.join("package.json"), r#"{"name": "app"}"#).unwrap();

        let mut table = toml::map::Map::new();
        table.insert(
            VERIFY_DEPS_BEFORE_RUN_KEY.to_string(),
            toml::Value::String("install".to_string()),
        );
        let global = GlobalConfig::from_table(table);
        let member_pkg = lpm_workspace::read_package_json(&member.join("package.json")).unwrap();

        {
            let _env = ScopedEnv::update([(VERIFY_DEPS_BEFORE_RUN_ENV, None)]);
            // pnpm-workspace.yaml wins over global config
            let (mode, source) = resolve_configured_verify_deps_mode(
                &member,
                Some(&member_pkg),
                Some(ws_root),
                Some(&global),
            )
            .unwrap()
            .unwrap();
            assert_eq!(mode, VerifyDepsMode::Prompt);
            assert_eq!(source, VerifyDepsSource::PnpmWorkspaceYaml);

            // workspace root package.json wins over pnpm-workspace.yaml
            std::fs::write(
                ws_root.join("package.json"),
                r#"{"name": "root", "private": true, "lpm": {"verifyDepsBeforeRun": "error"}}"#,
            )
            .unwrap();
            let (mode, source) = resolve_configured_verify_deps_mode(
                &member,
                Some(&member_pkg),
                Some(ws_root),
                Some(&global),
            )
            .unwrap()
            .unwrap();
            assert_eq!(mode, VerifyDepsMode::Error);
            assert_eq!(source, VerifyDepsSource::WorkspacePackageJson);

            // member package.json wins over workspace root package.json
            std::fs::write(
                member.join("package.json"),
                r#"{"name": "app", "lpm": {"verifyDepsBeforeRun": false}}"#,
            )
            .unwrap();
            let member_pkg =
                lpm_workspace::read_package_json(&member.join("package.json")).unwrap();
            let (mode, source) = resolve_configured_verify_deps_mode(
                &member,
                Some(&member_pkg),
                Some(ws_root),
                Some(&global),
            )
            .unwrap()
            .unwrap();
            assert_eq!(mode, VerifyDepsMode::Off);
            assert_eq!(source, VerifyDepsSource::ProjectPackageJson);
        }

        // env wins over member package.json
        let member_pkg = lpm_workspace::read_package_json(&member.join("package.json")).unwrap();
        let _env = ScopedEnv::set([(VERIFY_DEPS_BEFORE_RUN_ENV, OsString::from("install"))]);
        let (mode, source) = resolve_configured_verify_deps_mode(
            &member,
            Some(&member_pkg),
            Some(ws_root),
            Some(&global),
        )
        .unwrap()
        .unwrap();
        assert_eq!(mode, VerifyDepsMode::Install);
        assert_eq!(source, VerifyDepsSource::Env);

        // --no-verify-deps wins over env
        let eff = resolve_effective_verify_deps_mode(
            VerifyDepsCommand::Run,
            true,
            &member,
            Some(&member_pkg),
            Some(ws_root),
            Some(&global),
            true,
        )
        .unwrap();
        assert_eq!(eff, VerifyDepsMode::Off);
    }
}
