use std::path::Path;

use lpm_common::{LpmError, LpmRoot};
use lpm_resolver::ResolutionMode;
use lpm_workspace::PackageJson;

use crate::commands::config::GlobalConfig;

pub(crate) const RESOLUTION_MODE_KEY: &str = "resolution-mode";
pub(crate) const RESOLUTION_MODE_ENV: &str = "LPM_RESOLUTION_MODE";
pub(crate) const RESOLUTION_MODE_JSON_KEY: &str = "resolutionMode";

pub(crate) fn parse_resolution_mode_cli(raw: &str) -> Result<ResolutionMode, String> {
    ResolutionMode::parse_str(raw)
}

pub(crate) fn parse_resolution_mode_str(
    raw: &str,
    source: &str,
) -> Result<ResolutionMode, LpmError> {
    ResolutionMode::parse_str(raw).map_err(|detail| {
        LpmError::Config(format!(
            "invalid `{RESOLUTION_MODE_KEY}` in {source}: {detail}"
        ))
    })
}

pub(crate) fn parse_resolution_mode_json_value(
    value: &serde_json::Value,
    source: &str,
) -> Result<ResolutionMode, LpmError> {
    match value {
        serde_json::Value::String(raw) => parse_resolution_mode_str(raw, source),
        other => Err(LpmError::Config(format!(
            "invalid `{RESOLUTION_MODE_KEY}` in {source}: expected string `highest` or `lowest-direct`, got {other}"
        ))),
    }
}

pub(crate) fn parse_resolution_mode_toml_value(
    value: &toml::Value,
    source: &str,
) -> Result<ResolutionMode, LpmError> {
    match value {
        toml::Value::String(raw) => parse_resolution_mode_str(raw, source),
        other => Err(LpmError::Config(format!(
            "invalid `{RESOLUTION_MODE_KEY}` in {source}: expected string `highest` or `lowest-direct`, got {other}"
        ))),
    }
}

pub(crate) fn read_resolution_mode_env() -> Result<Option<ResolutionMode>, LpmError> {
    let Some(raw) = std::env::var_os(RESOLUTION_MODE_ENV) else {
        return Ok(None);
    };
    let text = raw.to_str().ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{RESOLUTION_MODE_ENV}`: must be valid UTF-8 (`highest` or `lowest-direct`)"
        ))
    })?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    parse_resolution_mode_str(text, RESOLUTION_MODE_ENV).map(Some)
}

pub(crate) fn read_resolution_mode_from_table(
    table: &toml::Table,
    source_path: &Path,
) -> Result<Option<ResolutionMode>, LpmError> {
    let Some(value) = table.get(RESOLUTION_MODE_KEY) else {
        return Ok(None);
    };
    parse_resolution_mode_toml_value(value, &source_path.display().to_string()).map(Some)
}

fn read_resolution_mode_from_toml(path: &Path) -> Result<Option<ResolutionMode>, LpmError> {
    let raw = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };
    let parsed: toml::Value = toml::from_str(&raw)
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;
    let toml::Value::Table(table) = parsed else {
        return Err(LpmError::Config(format!(
            "{} must be a TOML table at the top level",
            path.display()
        )));
    };
    read_resolution_mode_from_table(&table, path)
}

fn read_resolution_mode_from_global(
    global: Option<&GlobalConfig>,
) -> Result<Option<ResolutionMode>, LpmError> {
    let global_path = LpmRoot::from_env()?.root().join("config.toml");
    if let Some(cfg) = global {
        return read_resolution_mode_from_table(cfg.table(), &global_path);
    }
    let cfg = GlobalConfig::load_checked()?;
    read_resolution_mode_from_table(cfg.table(), &global_path)
}

fn read_package_json_resolution_mode(
    dir: &Path,
    source_label: &str,
) -> Result<Option<ResolutionMode>, LpmError> {
    let manifest_path = dir.join("package.json");
    if !manifest_path.exists() {
        return Ok(None);
    }
    let pkg = lpm_workspace::read_package_json(&manifest_path).map_err(|e| {
        LpmError::Config(format!("failed to read {}: {e}", manifest_path.display()))
    })?;
    pkg.lpm
        .as_ref()
        .and_then(|lpm| lpm.resolution_mode.as_ref())
        .map(|value| parse_resolution_mode_json_value(value, source_label))
        .transpose()
}

/// Resolve the effective `resolution-mode` using the precedence chain:
///
/// 1. CLI `--resolution-mode <highest|lowest-direct>`
/// 2. `LPM_RESOLUTION_MODE` environment variable
/// 3. Project `package.json > lpm.resolutionMode`
/// 4. Owning workspace root `package.json > lpm.resolutionMode`
/// 5. `pnpm-workspace.yaml > resolutionMode` (project dir, then workspace root)
/// 6. `./lpm.toml > resolution-mode` (project dir, then workspace root)
/// 7. `~/.lpm/config.toml > resolution-mode`
/// 8. Built-in default (`ResolutionMode::Highest`)
pub(crate) fn resolve_resolution_mode(
    project_dir: &Path,
    project_package: Option<&PackageJson>,
    workspace_root: Option<&Path>,
    cli_override: Option<ResolutionMode>,
    global: Option<&GlobalConfig>,
) -> Result<ResolutionMode, LpmError> {
    if let Some(mode) = cli_override {
        return Ok(mode);
    }
    if let Some(mode) = read_resolution_mode_env()? {
        return Ok(mode);
    }

    if let Some(pkg) = project_package {
        if let Some(value) = pkg
            .lpm
            .as_ref()
            .and_then(|lpm| lpm.resolution_mode.as_ref())
        {
            return parse_resolution_mode_json_value(
                value,
                &format!("package.json > lpm.{RESOLUTION_MODE_JSON_KEY}"),
            );
        }
    } else if let Some(mode) = read_package_json_resolution_mode(
        project_dir,
        &format!("package.json > lpm.{RESOLUTION_MODE_JSON_KEY}"),
    )? {
        return Ok(mode);
    }

    let discovered_ws_root = match workspace_root {
        Some(root) => Some(root.to_path_buf()),
        None => crate::workspace_discovery_cache::find_workspace_root(project_dir)
            .ok()
            .flatten(),
    };

    if let Some(ws_root) = discovered_ws_root.as_deref()
        && !lpm_workspace::is_same_directory(project_dir, ws_root)
        && let Some(mode) = read_package_json_resolution_mode(
            ws_root,
            &format!(
                "{} > lpm.{RESOLUTION_MODE_JSON_KEY}",
                ws_root.join("package.json").display()
            ),
        )?
    {
        return Ok(mode);
    }

    if let Some(value) = lpm_workspace::read_pnpm_workspace_resolution_mode(project_dir)
        .map_err(|e| LpmError::Config(e.to_string()))?
    {
        return parse_resolution_mode_json_value(
            &value,
            &format!(
                "{} > {RESOLUTION_MODE_JSON_KEY}",
                project_dir.join("pnpm-workspace.yaml").display()
            ),
        );
    }
    if let Some(ws_root) = discovered_ws_root.as_deref()
        && !lpm_workspace::is_same_directory(project_dir, ws_root)
        && let Some(value) = lpm_workspace::read_pnpm_workspace_resolution_mode(ws_root)
            .map_err(|e| LpmError::Config(e.to_string()))?
    {
        return parse_resolution_mode_json_value(
            &value,
            &format!(
                "{} > {RESOLUTION_MODE_JSON_KEY}",
                ws_root.join("pnpm-workspace.yaml").display()
            ),
        );
    }

    if let Some(mode) = read_resolution_mode_from_toml(&project_dir.join("lpm.toml"))? {
        return Ok(mode);
    }
    if let Some(ws_root) = discovered_ws_root.as_deref()
        && !lpm_workspace::is_same_directory(project_dir, ws_root)
        && let Some(mode) = read_resolution_mode_from_toml(&ws_root.join("lpm.toml"))?
    {
        return Ok(mode);
    }

    if let Some(mode) = read_resolution_mode_from_global(global)? {
        return Ok(mode);
    }

    Ok(ResolutionMode::Highest)
}

/// Canonical lockfile representation of `ResolutionMode`: `None` for the
/// default `highest` mode so existing v15 lockfiles remain byte-identical, and
/// `Some("lowest-direct")` otherwise.
pub(crate) fn lockfile_resolution_mode(mode: ResolutionMode) -> Option<&'static str> {
    match mode {
        ResolutionMode::Highest => None,
        ResolutionMode::LowestDirect => Some(mode.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_mode_precedence_cli_manifest_yaml_toml_global() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_path = dir.path().join("package.json");
        let yaml_path = dir.path().join("pnpm-workspace.yaml");
        let toml_path = dir.path().join("lpm.toml");

        std::fs::write(&pkg_path, r#"{"name":"demo","version":"1.0.0"}"#).unwrap();
        let empty_global = GlobalConfig::empty();

        assert_eq!(
            resolve_resolution_mode(dir.path(), None, None, None, Some(&empty_global)).unwrap(),
            ResolutionMode::Highest
        );

        let global_lowest = GlobalConfig::from_value(
            toml::from_str("resolution-mode = \"lowest-direct\"\n").unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolve_resolution_mode(dir.path(), None, None, None, Some(&global_lowest)).unwrap(),
            ResolutionMode::LowestDirect
        );

        std::fs::write(&toml_path, "resolution-mode = \"highest\"\n").unwrap();
        assert_eq!(
            resolve_resolution_mode(dir.path(), None, None, None, Some(&global_lowest)).unwrap(),
            ResolutionMode::Highest
        );

        std::fs::write(&yaml_path, "resolutionMode: lowest-direct\n").unwrap();
        assert_eq!(
            resolve_resolution_mode(dir.path(), None, None, None, Some(&empty_global)).unwrap(),
            ResolutionMode::LowestDirect
        );

        std::fs::write(
            &pkg_path,
            r#"{"name":"demo","version":"1.0.0","lpm":{"resolutionMode":"highest"}}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_resolution_mode(dir.path(), None, None, None, Some(&empty_global)).unwrap(),
            ResolutionMode::Highest
        );

        assert_eq!(
            resolve_resolution_mode(
                dir.path(),
                None,
                None,
                Some(ResolutionMode::LowestDirect),
                Some(&empty_global),
            )
            .unwrap(),
            ResolutionMode::LowestDirect
        );
    }

    #[test]
    fn resolution_mode_rejects_malformed_json_and_yaml_values_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"demo","version":"1.0.0","lpm":{"resolutionMode":123}}"#,
        )
        .unwrap();
        let empty_global = GlobalConfig::empty();
        let err =
            resolve_resolution_mode(dir.path(), None, None, None, Some(&empty_global)).unwrap_err();
        assert!(err.to_string().contains("resolution-mode"), "{err}");

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"demo","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "resolutionMode: time-based\n",
        )
        .unwrap();
        let err =
            resolve_resolution_mode(dir.path(), None, None, None, Some(&empty_global)).unwrap_err();
        assert!(err.to_string().contains("not yet supported"), "{err}");
    }
}
