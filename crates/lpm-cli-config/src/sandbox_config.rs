use lpm_common::LpmError;
use std::path::Path;

use crate::global_config::{GlobalConfig, parse_env_bool};

/// Raw key snapshot from a single TOML file. `None` means the key is absent
/// (fall through to the next tier); `Some` means the file explicitly set it.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct RawSandboxKeys {
    pub allow_degraded: Option<bool>,
    pub mode: Option<SandboxModeKey>,
}

/// Internal normalised representation of the `[sandbox] mode` TOML key.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SandboxModeKey {
    Default,
    Strict,
    None,
}

impl SandboxModeKey {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "strict" => Some(Self::Strict),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub fn loosens(self, floor: Self) -> bool {
        self.rank() < floor.rank()
    }

    fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Default => 1,
            Self::Strict => 2,
        }
    }
}

pub fn sandbox_mode_key_name(mode: SandboxModeKey) -> &'static str {
    match mode {
        SandboxModeKey::Default => "default",
        SandboxModeKey::Strict => "strict",
        SandboxModeKey::None => "none",
    }
}

/// The user-facing sandbox mode resolved from the precedence chain.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ResolvedSandboxMode {
    Default,
    Strict,
    None,
}

impl ResolvedSandboxMode {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Strict => "strict",
            Self::None => "none",
        }
    }

    pub fn as_str(&self) -> &'static str {
        self.name()
    }

    pub fn parse_for_security_floor(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "strict" => Some(Self::Strict),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub fn loosens(self, floor: Self) -> bool {
        self.rank() < floor.rank()
    }

    fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Default => 1,
            Self::Strict => 2,
        }
    }
}

/// `true` when `LPM_STRICT_SANDBOX` is set to a truthy value.
pub fn env_strict_sandbox_set() -> bool {
    std::env::var("LPM_STRICT_SANDBOX")
        .ok()
        .as_deref()
        .and_then(parse_env_bool)
        == Some(true)
}

/// Whether dependency builds that take their sandbox from any of
/// `project_dirs` may run without write containment.
pub fn dependency_builds_may_run_unsandboxed<'a>(
    project_dirs: impl IntoIterator<Item = &'a Path>,
    no_sandbox_flag: bool,
    global_config: &GlobalConfig,
) -> bool {
    no_sandbox_flag
        || sandbox_keys_may_turn_it_off(read_sandbox_keys_from_table(
            global_config.table(),
            "~/.lpm/config.toml",
        ))
        || project_dirs.into_iter().any(project_sandbox_may_be_off)
}

/// Whether the `lpm.toml` in `project_dir` may set the sandbox mode to `none`.
pub fn project_sandbox_may_be_off(project_dir: &Path) -> bool {
    sandbox_keys_may_turn_it_off(read_project_sandbox_keys_from_file(
        &project_dir.join("lpm.toml"),
    ))
}

fn sandbox_keys_may_turn_it_off(keys: Result<RawSandboxKeys, LpmError>) -> bool {
    keys.map_or(true, |keys| keys.mode == Some(SandboxModeKey::None))
}

/// Read and strictly validate the sandbox keys from a repository `lpm.toml`.
pub fn read_project_sandbox_keys_from_file(path: &Path) -> Result<RawSandboxKeys, LpmError> {
    let Some(table) = crate::project_config::load_project_toml_table(path)? else {
        return Ok(RawSandboxKeys::default());
    };
    read_sandbox_keys_from_table(&table, &path.display().to_string())
}

/// Read the sandbox keys from a single TOML file (used for global `config.toml`).
pub fn read_sandbox_keys_from_file(path: &Path) -> Result<RawSandboxKeys, LpmError> {
    let raw = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Ok(RawSandboxKeys::default());
        }
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };

    let parsed: toml::Value = toml::from_str(&raw)
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;

    let table = match parsed {
        toml::Value::Table(t) => t,
        _ => {
            return Err(LpmError::Config(format!(
                "{} must be a TOML table at the top level",
                path.display()
            )));
        }
    };

    read_sandbox_keys_from_table(&table, &path.display().to_string())
}

/// Reads only keys nested under `[sandbox]` (a top-level `allow-degraded` is
/// ignored) and rejects unknown `mode` strings rather than silently falling
/// back so typos cannot downgrade sandboxing.
pub fn read_sandbox_keys_from_table(
    table: &toml::map::Map<String, toml::Value>,
    source: &str,
) -> Result<RawSandboxKeys, LpmError> {
    let mut keys = RawSandboxKeys::default();

    if let Some(sandbox_section) = table.get("sandbox") {
        let sb_table = sandbox_section.as_table().ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `[sandbox]` must be a TOML table, got {sandbox_section}",
                source,
            ))
        })?;

        if let Some(value) = sb_table.get("allow-degraded") {
            keys.allow_degraded = Some(coerce_bool(value).ok_or_else(|| {
                LpmError::Config(format!(
                    "{}: `[sandbox] allow-degraded` must be a boolean (`true`, `false`) or one \
                     of the string aliases (\"true\", \"false\", \"1\", \"0\", \"yes\", \"no\"), \
                     got {value}",
                    source,
                ))
            })?);
        }

        if let Some(value) = sb_table.get("mode") {
            let raw = value.as_str().ok_or_else(|| {
                LpmError::Config(format!(
                    "{}: `[sandbox] mode` must be a string, got {value}",
                    source,
                ))
            })?;
            let parsed = SandboxModeKey::parse(raw).ok_or_else(|| {
                LpmError::Config(format!(
                    "{}: `[sandbox] mode` must be one of \"default\", \"strict\", \"none\", \
                     got {raw:?}",
                    source,
                ))
            })?;
            keys.mode = Some(parsed);
        }
    }

    Ok(keys)
}

fn coerce_bool(value: &toml::Value) -> Option<bool> {
    match value {
        toml::Value::Boolean(b) => Some(*b),
        toml::Value::String(s) => match s.as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}
