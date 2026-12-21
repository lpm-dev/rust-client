use std::path::{Path, PathBuf};

use lpm_common::{LpmError, LpmRoot};

use crate::global_config::{GlobalConfig, parse_user_bool};

pub const PREFER_OFFLINE_KEY: &str = "prefer-offline";
pub const PREFER_OFFLINE_ENV: &str = "LPM_PREFER_OFFLINE";

/// Resolve the effective `--prefer-offline` setting using the precedence chain:
///
/// 1. CLI `--offline` (forces `false` because full offline mode supersedes)
/// 2. CLI `--prefer-offline` / `--no-prefer-offline`
/// 3. `LPM_PREFER_OFFLINE` environment variable
/// 4. `./lpm.toml > prefer-offline` (then owning workspace root `lpm.toml` if distinct)
/// 5. `~/.lpm/config.toml > prefer-offline`
/// 6. Built-in default (`false`)
pub fn resolve_prefer_offline_with_workspace_root(
    project_dir: &Path,
    workspace_root: impl FnOnce() -> Option<PathBuf>,
    cli_prefer_offline: bool,
    cli_no_prefer_offline: bool,
    offline: bool,
    global: Option<&GlobalConfig>,
) -> Result<bool, LpmError> {
    if offline {
        return Ok(false);
    }
    if cli_prefer_offline {
        return Ok(true);
    }
    if cli_no_prefer_offline {
        return Ok(false);
    }
    if let Some(env_val) = read_prefer_offline_env()? {
        return Ok(env_val);
    }
    if let Some(project_val) = read_prefer_offline_from_toml(&project_dir.join("lpm.toml"))? {
        return Ok(project_val);
    }
    if let Some(ws_root) = workspace_root()
        && !lpm_workspace::is_same_directory(&ws_root, project_dir)
        && let Some(ws_val) = read_prefer_offline_from_toml(&ws_root.join("lpm.toml"))?
    {
        return Ok(ws_val);
    }
    if let Some(global_val) = read_prefer_offline_from_global(global)? {
        return Ok(global_val);
    }
    Ok(false)
}

/// Resolve `--prefer-offline` for project-independent commands (`lpm install -g`):
/// CLI > `LPM_PREFER_OFFLINE` > `~/.lpm/config.toml` > `false`.
pub fn resolve_prefer_offline_global(
    cli_prefer_offline: bool,
    cli_no_prefer_offline: bool,
    offline: bool,
    global: Option<&GlobalConfig>,
) -> Result<bool, LpmError> {
    if offline {
        return Ok(false);
    }
    if cli_prefer_offline {
        return Ok(true);
    }
    if cli_no_prefer_offline {
        return Ok(false);
    }
    if let Some(env_val) = read_prefer_offline_env()? {
        return Ok(env_val);
    }
    if let Some(global_val) = read_prefer_offline_from_global(global)? {
        return Ok(global_val);
    }
    Ok(false)
}

pub fn read_prefer_offline_env() -> Result<Option<bool>, LpmError> {
    let raw = match std::env::var(PREFER_OFFLINE_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(LpmError::Config(format!(
                "invalid `{PREFER_OFFLINE_ENV}`: must be valid UTF-8 (`true` or `false`)"
            )));
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    parse_prefer_offline_bool(trimmed).map(Some).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{PREFER_OFFLINE_ENV}` value `{trimmed}`: expected `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`, `enabled`, or `disabled`"
        ))
    })
}

pub fn parse_prefer_offline_bool(raw: &str) -> Option<bool> {
    parse_user_bool(&raw.trim().to_ascii_lowercase())
}

pub fn read_prefer_offline_from_table(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<Option<bool>, LpmError> {
    let Some(value) = table.get(PREFER_OFFLINE_KEY) else {
        return Ok(None);
    };
    match value {
        toml::Value::Boolean(b) => Ok(Some(*b)),
        toml::Value::String(s) => parse_prefer_offline_bool(s).map(Some).ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `{PREFER_OFFLINE_KEY}` must be a boolean (`true` or `false`), got `{s}`",
                path.display()
            ))
        }),
        other => Err(LpmError::Config(format!(
            "{}: `{PREFER_OFFLINE_KEY}` must be a boolean (`true` or `false`), got {other}",
            path.display()
        ))),
    }
}

fn read_prefer_offline_from_global(
    global: Option<&GlobalConfig>,
) -> Result<Option<bool>, LpmError> {
    let global_path = LpmRoot::from_env()?.root().join("config.toml");
    if let Some(cfg) = global {
        return read_prefer_offline_from_table(cfg.table(), &global_path);
    }
    let cfg = GlobalConfig::load_checked()?;
    read_prefer_offline_from_table(cfg.table(), &global_path)
}

fn read_prefer_offline_from_toml(path: &Path) -> Result<Option<bool>, LpmError> {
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
    read_prefer_offline_from_table(&table, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_prefer_offline_from_toml_accepts_booleans_and_rejects_invalid_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");

        assert_eq!(read_prefer_offline_from_toml(&path).unwrap(), None);

        std::fs::write(&path, "prefer-offline = true\n").unwrap();
        assert_eq!(read_prefer_offline_from_toml(&path).unwrap(), Some(true));

        std::fs::write(&path, "prefer-offline = \"false\"\n").unwrap();
        assert_eq!(read_prefer_offline_from_toml(&path).unwrap(), Some(false));

        std::fs::write(&path, "prefer-offline = \"enabled\"\n").unwrap();
        assert_eq!(read_prefer_offline_from_toml(&path).unwrap(), Some(true));

        std::fs::write(&path, "prefer-offline = \"DISABLED\"\n").unwrap();
        assert_eq!(read_prefer_offline_from_toml(&path).unwrap(), Some(false));

        std::fs::write(&path, "prefer-offline = \"maybe\"\n").unwrap();
        let err = read_prefer_offline_from_toml(&path).unwrap_err();
        assert!(err.to_string().contains("prefer-offline"), "{err}");

        std::fs::write(&path, "prefer-offline = 123\n").unwrap();
        assert!(read_prefer_offline_from_toml(&path).is_err());
    }

    #[test]
    fn resolve_prefer_offline_honors_cli_and_offline_precedence() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lpm.toml"), "prefer-offline = true\n").unwrap();
        let empty = GlobalConfig::empty();

        assert!(
            !resolve_prefer_offline_with_workspace_root(
                dir.path(),
                || None,
                true,
                false,
                true,
                Some(&empty)
            )
            .unwrap()
        );
        assert!(
            !resolve_prefer_offline_with_workspace_root(
                dir.path(),
                || None,
                false,
                true,
                false,
                Some(&empty)
            )
            .unwrap()
        );
        assert!(
            resolve_prefer_offline_with_workspace_root(
                dir.path(),
                || None,
                true,
                false,
                false,
                Some(&empty)
            )
            .unwrap()
        );
    }

    #[test]
    fn resolve_prefer_offline_skips_workspace_lookup_when_higher_precedence_decides() {
        let dir = tempfile::tempdir().unwrap();
        let empty = GlobalConfig::empty();
        let unreachable_lookup = || -> Option<PathBuf> {
            panic!("workspace root lookup must not run when higher precedence decides");
        };

        assert!(
            !resolve_prefer_offline_with_workspace_root(
                dir.path(),
                unreachable_lookup,
                false,
                false,
                true,
                Some(&empty),
            )
            .unwrap()
        );
        assert!(
            resolve_prefer_offline_with_workspace_root(
                dir.path(),
                unreachable_lookup,
                true,
                false,
                false,
                Some(&empty),
            )
            .unwrap()
        );
        assert!(
            !resolve_prefer_offline_with_workspace_root(
                dir.path(),
                unreachable_lookup,
                false,
                true,
                false,
                Some(&empty),
            )
            .unwrap()
        );

        std::fs::write(dir.path().join("lpm.toml"), "prefer-offline = true\n").unwrap();
        assert!(
            resolve_prefer_offline_with_workspace_root(
                dir.path(),
                unreachable_lookup,
                false,
                false,
                false,
                Some(&empty),
            )
            .unwrap()
        );
    }

    #[test]
    fn resolve_prefer_offline_reads_workspace_root_lpm_toml_when_project_unset() {
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(ws.path().join("lpm.toml"), "prefer-offline = true\n").unwrap();
        let empty = GlobalConfig::empty();
        let mut lookups = 0usize;

        let resolved = resolve_prefer_offline_with_workspace_root(
            &member,
            || {
                lookups += 1;
                Some(ws.path().to_path_buf())
            },
            false,
            false,
            false,
            Some(&empty),
        )
        .unwrap();

        assert!(resolved);
        assert_eq!(lookups, 1);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_prefer_offline_follows_symlinked_project_lpm_toml() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("shared-lpm.toml");
        std::fs::write(&target, "prefer-offline = true\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("lpm.toml")).unwrap();
        let empty = GlobalConfig::empty();

        assert!(
            resolve_prefer_offline_with_workspace_root(
                dir.path(),
                || None,
                false,
                false,
                false,
                Some(&empty)
            )
            .unwrap()
        );
    }
}
