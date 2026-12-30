use lpm_common::{
    ENV_PACKAGE_IMPORT_METHOD, LpmError, PACKAGE_IMPORT_METHOD_KEY, PACKAGE_IMPORT_METHOD_VALUES,
    PackageImportMethod,
};

use crate::global_config::GlobalConfig;
use crate::precedence::{PolicyInputs, PolicyKind, PurePolicyKnob, resolve_pure_policy};

impl PurePolicyKnob for PackageImportMethod {
    const NAME: &'static str = PACKAGE_IMPORT_METHOD_KEY;
    const KIND: PolicyKind = PolicyKind::New;

    fn loosens(self, floor: Self) -> bool {
        PackageImportMethod::loosens(self, floor)
    }
}

/// Parse a `package-import-method` value for `~/.lpm/config.toml`, `lpm.toml`,
/// or `LPM_PACKAGE_IMPORT_METHOD`, failing loudly on unknown values.
pub fn parse_package_import_method(
    raw: &str,
    surface: &str,
) -> Result<PackageImportMethod, LpmError> {
    PackageImportMethod::parse(raw).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{PACKAGE_IMPORT_METHOD_KEY}` value '{raw}' in {surface}; must be one of: {}",
            PACKAGE_IMPORT_METHOD_VALUES.join(" | ")
        ))
    })
}

/// Parse an `.npmrc` `package-import-method` value (accepting `"clone-or-copy"`
/// as `Clone`), failing loudly on unknown values.
pub fn parse_npmrc_package_import_method(
    raw: &str,
    surface: &str,
) -> Result<PackageImportMethod, LpmError> {
    PackageImportMethod::parse_npmrc(raw).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{PACKAGE_IMPORT_METHOD_KEY}` value '{raw}' in {surface}; must be one of: {} | clone-or-copy",
            PACKAGE_IMPORT_METHOD_VALUES.join(" | ")
        ))
    })
}

/// Read and validate `LPM_PACKAGE_IMPORT_METHOD` from the environment if set
/// and non-empty.
pub fn read_package_import_method_env() -> Result<Option<PackageImportMethod>, LpmError> {
    let Ok(raw) = std::env::var(ENV_PACKAGE_IMPORT_METHOD) else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    parse_package_import_method(&raw, ENV_PACKAGE_IMPORT_METHOD).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageImportMethodSource {
    ManagedPolicy,
    EnvVar,
    NpmConfigEnv,
    ProjectToml,
    Npmrc,
    GlobalConfig,
    UserNpmrc,
    Default,
}

impl PackageImportMethodSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManagedPolicy => "managed security policy",
            Self::EnvVar => ENV_PACKAGE_IMPORT_METHOD,
            Self::NpmConfigEnv => "NPM_CONFIG_PACKAGE_IMPORT_METHOD",
            Self::ProjectToml => "lpm.toml",
            Self::Npmrc => ".npmrc",
            Self::GlobalConfig => "~/.lpm/config.toml",
            Self::UserNpmrc => "~/.npmrc",
            Self::Default => "default",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPackageImportMethod {
    pub method: PackageImportMethod,
    pub source: PackageImportMethodSource,
}

/// Inputs for resolving the effective `package-import-method` under the
/// monotonic user-is-floor precedence contract.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackageImportMethodInputs {
    pub managed: Option<PackageImportMethod>,
    pub user: Option<PackageImportMethod>,
    pub user_npmrc: Option<PackageImportMethod>,
    pub project_toml: Option<PackageImportMethod>,
    pub npmrc: Option<PackageImportMethod>,
    pub npm_config_env: Option<PackageImportMethod>,
    pub env: Option<PackageImportMethod>,
    pub force_security_floor: bool,
}

/// Resolve `package-import-method` across all non-managed layers using the
/// user-is-floor rule (`~/.lpm/config.toml` / `~/.npmrc` -> `lpm.toml` /
/// project `.npmrc` -> `LPM_PACKAGE_IMPORT_METHOD` / `NPM_CONFIG_PACKAGE_IMPORT_METHOD`).
///
/// Callers with an active managed policy MUST enforce that no explicit layer
/// weakens below `inputs.managed` (failing closed with
/// `LpmError::ManagedPolicyDenied`) before or alongside calling this function.
pub fn resolve_package_import_method_layers(
    inputs: PackageImportMethodInputs,
) -> ResolvedPackageImportMethod {
    let (cli, cli_source) = match (inputs.env, inputs.npm_config_env) {
        (Some(env_val), _) => (Some(env_val), PackageImportMethodSource::EnvVar),
        (None, Some(npm_env_val)) => (Some(npm_env_val), PackageImportMethodSource::NpmConfigEnv),
        (None, None) => (None, PackageImportMethodSource::Default),
    };
    let (user, user_source) = match (inputs.user, inputs.user_npmrc) {
        (Some(user_val), _) => (Some(user_val), PackageImportMethodSource::GlobalConfig),
        (None, Some(npmrc_val)) => (Some(npmrc_val), PackageImportMethodSource::UserNpmrc),
        (None, None) => (None, PackageImportMethodSource::Default),
    };
    let (project, project_source) = match (inputs.project_toml, inputs.npmrc) {
        (Some(toml_val), _) => (Some(toml_val), PackageImportMethodSource::ProjectToml),
        (None, Some(npmrc_val)) => (Some(npmrc_val), PackageImportMethodSource::Npmrc),
        (None, None) => (None, PackageImportMethodSource::Default),
    };
    let resolution = resolve_pure_policy(PolicyInputs {
        cli,
        project,
        user,
        default: PackageImportMethod::Auto,
        force_security_floor: inputs.force_security_floor,
    });
    let mut method = resolution.effective;
    let mut source = match resolution.effective_source {
        crate::precedence::PolicyTier::Cli => cli_source,
        crate::precedence::PolicyTier::Project => project_source,
        crate::precedence::PolicyTier::User => user_source,
        crate::precedence::PolicyTier::Default => PackageImportMethodSource::Default,
    };
    if let Some(managed) = inputs.managed
        && method.loosens(managed)
    {
        method = managed;
        source = PackageImportMethodSource::ManagedPolicy;
    }
    ResolvedPackageImportMethod { method, source }
}

/// Resolve global + env `package-import-method` (for contexts without a project
/// directory, e.g. `lpm fetch`).
pub fn resolve_global_package_import_method(
    global: &GlobalConfig,
) -> Result<ResolvedPackageImportMethod, LpmError> {
    let user = global.get_package_import_method()?;
    let env = read_package_import_method_env()?;
    let force_security_floor = global.get_bool("force-security-floor").unwrap_or(false);
    Ok(resolve_package_import_method_layers(
        PackageImportMethodInputs {
            managed: None,
            user,
            user_npmrc: None,
            project_toml: None,
            npmrc: None,
            npm_config_env: None,
            env,
            force_security_floor,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_floor_blocks_weaker_project_but_honors_stricter_project() {
        let weaker = resolve_package_import_method_layers(PackageImportMethodInputs {
            user: Some(PackageImportMethod::Copy),
            project_toml: Some(PackageImportMethod::Hardlink),
            ..Default::default()
        });
        assert_eq!(weaker.method, PackageImportMethod::Copy);
        assert_eq!(weaker.source, PackageImportMethodSource::GlobalConfig);

        let stricter = resolve_package_import_method_layers(PackageImportMethodInputs {
            user: Some(PackageImportMethod::Auto),
            project_toml: Some(PackageImportMethod::Copy),
            ..Default::default()
        });
        assert_eq!(stricter.method, PackageImportMethod::Copy);
        assert_eq!(stricter.source, PackageImportMethodSource::ProjectToml);
    }

    #[test]
    fn npmrc_clone_or_copy_tightens_default_and_project_toml_takes_precedence() {
        let npmrc_clone = resolve_package_import_method_layers(PackageImportMethodInputs {
            npmrc: Some(parse_npmrc_package_import_method("clone-or-copy", ".npmrc").unwrap()),
            ..Default::default()
        });
        assert_eq!(npmrc_clone.method, PackageImportMethod::Clone);
        assert_eq!(npmrc_clone.source, PackageImportMethodSource::Npmrc);

        let toml_wins = resolve_package_import_method_layers(PackageImportMethodInputs {
            project_toml: Some(PackageImportMethod::Copy),
            npmrc: Some(PackageImportMethod::Clone),
            ..Default::default()
        });
        assert_eq!(toml_wins.method, PackageImportMethod::Copy);
        assert_eq!(toml_wins.source, PackageImportMethodSource::ProjectToml);
    }

    #[test]
    fn managed_floor_upgrades_unset_default() {
        let resolved = resolve_package_import_method_layers(PackageImportMethodInputs {
            managed: Some(PackageImportMethod::Clone),
            ..Default::default()
        });
        assert_eq!(resolved.method, PackageImportMethod::Clone);
        assert_eq!(resolved.source, PackageImportMethodSource::ManagedPolicy);
    }

    #[test]
    fn env_overrides_user_unless_force_security_floor_is_enabled() {
        let normal = resolve_package_import_method_layers(PackageImportMethodInputs {
            user: Some(PackageImportMethod::Copy),
            env: Some(PackageImportMethod::Hardlink),
            force_security_floor: false,
            ..Default::default()
        });
        assert_eq!(normal.method, PackageImportMethod::Hardlink);
        assert_eq!(normal.source, PackageImportMethodSource::EnvVar);

        let forced = resolve_package_import_method_layers(PackageImportMethodInputs {
            user: Some(PackageImportMethod::Copy),
            env: Some(PackageImportMethod::Hardlink),
            force_security_floor: true,
            ..Default::default()
        });
        assert_eq!(forced.method, PackageImportMethod::Copy);
        assert_eq!(forced.source, PackageImportMethodSource::GlobalConfig);
    }
}
