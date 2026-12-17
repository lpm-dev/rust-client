use std::path::Path;

use lpm_common::{LpmError, LpmRoot};
use lpm_resolver::ResolutionMode;
use lpm_workspace::PackageJson;

use crate::commands::config::GlobalConfig;

pub(crate) const RESOLUTION_MODE_KEY: &str = "resolution-mode";
pub(crate) const RESOLUTION_MODE_ENV: &str = "LPM_RESOLUTION_MODE";
pub(crate) const RESOLUTION_MODE_JSON_KEY: &str = "resolutionMode";
const PKG_JSON_RESOLUTION_MODE_LABEL: &str = "package.json > lpm.resolutionMode";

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

pub(crate) fn read_resolution_mode_from_global(
    global: Option<&GlobalConfig>,
) -> Result<Option<ResolutionMode>, LpmError> {
    if let Some(cfg) = global {
        let Some(value) = cfg.table().get(RESOLUTION_MODE_KEY) else {
            return Ok(None);
        };
        let global_path = LpmRoot::from_env()?.root().join("config.toml");
        return parse_resolution_mode_toml_value(value, &global_path.display().to_string())
            .map(Some);
    }
    let cfg = GlobalConfig::load_checked()?;
    let Some(value) = cfg.table().get(RESOLUTION_MODE_KEY) else {
        return Ok(None);
    };
    let global_path = LpmRoot::from_env()?.root().join("config.toml");
    parse_resolution_mode_toml_value(value, &global_path.display().to_string()).map(Some)
}

fn read_package_json_resolution_mode(
    dir: &Path,
    source_label: &str,
) -> Result<Option<ResolutionMode>, LpmError> {
    let manifest_path = dir.join("package.json");
    let raw = match lpm_common::read_text_file_capped(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => {
            return Err(LpmError::Config(format!(
                "failed to read {}: {error}",
                manifest_path.display()
            )));
        }
    };
    let pkg: PackageJson =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&raw)).map_err(|error| {
            LpmError::Config(format!(
                "failed to parse {}: {error}",
                manifest_path.display()
            ))
        })?;
    read_package_resolution_mode(&pkg, source_label)
}

fn read_package_resolution_mode(
    pkg: &PackageJson,
    source_label: &str,
) -> Result<Option<ResolutionMode>, LpmError> {
    pkg.lpm
        .as_ref()
        .and_then(|lpm| lpm.resolution_mode.as_ref())
        .map(|value| parse_resolution_mode_json_value(value, source_label))
        .transpose()
}

fn read_pnpm_yaml_resolution_mode(dir: &Path) -> Result<Option<ResolutionMode>, LpmError> {
    let Some(value) = lpm_workspace::read_pnpm_workspace_resolution_mode(dir)
        .map_err(|e| LpmError::Config(e.to_string()))?
    else {
        return Ok(None);
    };
    parse_resolution_mode_json_value(
        &value,
        &format!(
            "{} > {RESOLUTION_MODE_JSON_KEY}",
            dir.join("pnpm-workspace.yaml").display()
        ),
    )
    .map(Some)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum WorkspaceRootHint<'a> {
    /// Discover the owning workspace root (propagating malformed workspace YAML errors).
    Discover,
    /// Caller already determined whether an owning workspace root exists (`None` = standalone).
    Known(Option<&'a Path>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResolutionModeSource {
    Cli,
    Env,
    ProjectPackageJson,
    WorkspacePackageJson,
    ProjectPnpmWorkspaceYaml,
    WorkspacePnpmWorkspaceYaml,
    ProjectLpmToml,
    WorkspaceLpmToml,
    GlobalConfig,
    Default,
}

/// Preloaded workspace-root resolution-mode tiers so monorepo loops avoid
/// re-reading and re-parsing root `package.json`, `pnpm-workspace.yaml`,
/// `lpm.toml`, and `~/.lpm/config.toml` per member.
#[derive(Clone, Debug)]
pub(crate) struct WorkspaceResolutionModeBase {
    workspace_root: std::path::PathBuf,
    cli_override: Option<ResolutionMode>,
    env_override: Option<ResolutionMode>,
    ws_package_json: Option<ResolutionMode>,
    ws_pnpm_yaml: Option<ResolutionMode>,
    ws_lpm_toml: Option<ResolutionMode>,
    global: Option<ResolutionMode>,
}

impl WorkspaceResolutionModeBase {
    pub(crate) fn load(
        workspace_root: &Path,
        root_package: Option<&PackageJson>,
        cli_override: Option<ResolutionMode>,
        global: Option<&GlobalConfig>,
    ) -> Result<Self, LpmError> {
        if cli_override.is_some() {
            return Ok(Self {
                workspace_root: workspace_root.to_path_buf(),
                cli_override,
                env_override: None,
                ws_package_json: None,
                ws_pnpm_yaml: None,
                ws_lpm_toml: None,
                global: None,
            });
        }
        let env_override = read_resolution_mode_env()?;
        if env_override.is_some() {
            return Ok(Self {
                workspace_root: workspace_root.to_path_buf(),
                cli_override: None,
                env_override,
                ws_package_json: None,
                ws_pnpm_yaml: None,
                ws_lpm_toml: None,
                global: None,
            });
        }
        let ws_pkg_label = format!(
            "{} > lpm.{RESOLUTION_MODE_JSON_KEY}",
            workspace_root.join("package.json").display()
        );
        let ws_package_json = match root_package {
            Some(pkg) => read_package_resolution_mode(pkg, &ws_pkg_label)?,
            None => read_package_json_resolution_mode(workspace_root, &ws_pkg_label)?,
        };
        let ws_pnpm_yaml = read_pnpm_yaml_resolution_mode(workspace_root)?;
        let ws_lpm_toml = read_resolution_mode_from_toml(&workspace_root.join("lpm.toml"))?;
        let global_mode = read_resolution_mode_from_global(global)?;
        Ok(Self {
            workspace_root: workspace_root.to_path_buf(),
            cli_override: None,
            env_override: None,
            ws_package_json,
            ws_pnpm_yaml,
            ws_lpm_toml,
            global: global_mode,
        })
    }

    pub(crate) fn root_resolution_mode(&self) -> ResolutionMode {
        self.cli_override
            .or(self.env_override)
            .or(self.ws_package_json)
            .or(self.ws_pnpm_yaml)
            .or(self.ws_lpm_toml)
            .or(self.global)
            .unwrap_or(ResolutionMode::Highest)
    }

    pub(crate) fn resolve_for_member(
        &self,
        member_dir: &Path,
        member_package: Option<&PackageJson>,
    ) -> Result<ResolutionMode, LpmError> {
        if let Some(mode) = self.cli_override {
            return Ok(mode);
        }
        if let Some(mode) = self.env_override {
            return Ok(mode);
        }
        let is_root = lpm_workspace::is_same_directory(member_dir, &self.workspace_root);
        if is_root {
            if let Some(mode) = self.ws_package_json {
                return Ok(mode);
            }
            if let Some(mode) = self.ws_pnpm_yaml {
                return Ok(mode);
            }
            if let Some(mode) = self.ws_lpm_toml {
                return Ok(mode);
            }
            return Ok(self.global.unwrap_or(ResolutionMode::Highest));
        }
        if let Some(pkg) = member_package {
            if let Some(mode) = read_package_resolution_mode(pkg, PKG_JSON_RESOLUTION_MODE_LABEL)? {
                return Ok(mode);
            }
        } else if let Some(mode) =
            read_package_json_resolution_mode(member_dir, PKG_JSON_RESOLUTION_MODE_LABEL)?
        {
            return Ok(mode);
        }
        if let Some(mode) = self.ws_package_json {
            return Ok(mode);
        }
        if let Some(mode) = read_pnpm_yaml_resolution_mode(member_dir)? {
            return Ok(mode);
        }
        if let Some(mode) = self.ws_pnpm_yaml {
            return Ok(mode);
        }
        if let Some(mode) = read_resolution_mode_from_toml(&member_dir.join("lpm.toml"))? {
            return Ok(mode);
        }
        if let Some(mode) = self.ws_lpm_toml {
            return Ok(mode);
        }
        Ok(self.global.unwrap_or(ResolutionMode::Highest))
    }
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
    let hint = match workspace_root {
        Some(root) => WorkspaceRootHint::Known(Some(root)),
        None => WorkspaceRootHint::Discover,
    };
    resolve_resolution_mode_with_hint(project_dir, project_package, hint, cli_override, global)
}

pub(crate) fn resolve_resolution_mode_with_hint(
    project_dir: &Path,
    project_package: Option<&PackageJson>,
    workspace_hint: WorkspaceRootHint<'_>,
    cli_override: Option<ResolutionMode>,
    global: Option<&GlobalConfig>,
) -> Result<ResolutionMode, LpmError> {
    resolve_resolution_mode_with_source(
        project_dir,
        project_package,
        workspace_hint,
        cli_override,
        global,
    )
    .map(|(mode, _)| mode)
}

pub(crate) fn resolve_resolution_mode_with_source(
    project_dir: &Path,
    project_package: Option<&PackageJson>,
    workspace_hint: WorkspaceRootHint<'_>,
    cli_override: Option<ResolutionMode>,
    global: Option<&GlobalConfig>,
) -> Result<(ResolutionMode, ResolutionModeSource), LpmError> {
    if let Some(mode) = cli_override {
        return Ok((mode, ResolutionModeSource::Cli));
    }
    if let Some(mode) = read_resolution_mode_env()? {
        return Ok((mode, ResolutionModeSource::Env));
    }

    let pkg_label = format!("package.json > lpm.{RESOLUTION_MODE_JSON_KEY}");
    if let Some(pkg) = project_package {
        if let Some(mode) = read_package_resolution_mode(pkg, &pkg_label)? {
            return Ok((mode, ResolutionModeSource::ProjectPackageJson));
        }
    } else if let Some(mode) = read_package_json_resolution_mode(project_dir, &pkg_label)? {
        return Ok((mode, ResolutionModeSource::ProjectPackageJson));
    }

    let discovered_ws_root = match workspace_hint {
        WorkspaceRootHint::Known(root) => root.map(Path::to_path_buf),
        WorkspaceRootHint::Discover => {
            crate::workspace_discovery_cache::find_workspace_root(project_dir).map_err(|error| {
                LpmError::Workspace(format!("workspace discovery failed: {error}"))
            })?
        }
    };
    let distinct_ws_root = discovered_ws_root
        .as_deref()
        .filter(|ws_root| !lpm_workspace::is_same_directory(project_dir, ws_root));

    if let Some(ws_root) = distinct_ws_root
        && let Some(mode) = read_package_json_resolution_mode(
            ws_root,
            &format!(
                "{} > lpm.{RESOLUTION_MODE_JSON_KEY}",
                ws_root.join("package.json").display()
            ),
        )?
    {
        return Ok((mode, ResolutionModeSource::WorkspacePackageJson));
    }

    if let Some(mode) = read_pnpm_yaml_resolution_mode(project_dir)? {
        return Ok((mode, ResolutionModeSource::ProjectPnpmWorkspaceYaml));
    }
    if let Some(ws_root) = distinct_ws_root
        && let Some(mode) = read_pnpm_yaml_resolution_mode(ws_root)?
    {
        return Ok((mode, ResolutionModeSource::WorkspacePnpmWorkspaceYaml));
    }

    if let Some(mode) = read_resolution_mode_from_toml(&project_dir.join("lpm.toml"))? {
        return Ok((mode, ResolutionModeSource::ProjectLpmToml));
    }
    if let Some(ws_root) = distinct_ws_root
        && let Some(mode) = read_resolution_mode_from_toml(&ws_root.join("lpm.toml"))?
    {
        return Ok((mode, ResolutionModeSource::WorkspaceLpmToml));
    }

    if let Some(mode) = read_resolution_mode_from_global(global)? {
        return Ok((mode, ResolutionModeSource::GlobalConfig));
    }

    Ok((ResolutionMode::Highest, ResolutionModeSource::Default))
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
