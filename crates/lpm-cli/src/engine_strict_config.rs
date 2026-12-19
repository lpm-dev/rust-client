//! `engine-strict` config loader.
//!
//! Splits default enforcement between the project's own root manifest and
//! installed dependencies:
//! - Root `engines.lpm` and `engines.node` stay **strict by default**.
//! - Installed dependency `engines.node` **warns by default**, and becomes
//!   strict when `engine-strict = true` is explicitly configured.
//!
//! ## Precedence (highest wins)
//!
//! 1. `--no-engine-strict` CLI flag (disables both root and dependency enforcement).
//! 2. `package.json > lpm > engineStrict` on the workspace root (explicit `true`
//!    enforces both root and dependencies; explicit `false` disables both).
//! 3. Project `<root>/.npmrc` `engine-strict=true|false`.
//! 4. `~/.lpm/config.toml` key `engine-strict` (per-user, this machine).
//! 5. User `~/.npmrc` `engine-strict=true|false`.
//! 6. Default: root strict (`true`), dependency engines warn-only (`false`).

use crate::commands::config::GlobalConfig;
use lpm_registry::npmrc::NpmrcConfig;
use lpm_workspace::PackageJson;
use std::path::Path;

/// Resolved value of root `engine-strict` enforcement.
pub type EngineStrict = bool;

/// Default root value when no source sets `engine-strict`.
pub const DEFAULT_ENGINE_STRICT: EngineStrict = true;

/// Where the effective `engine-strict` policy came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineStrictSource {
    CliFlag,
    PackageJson,
    ProjectNpmrc,
    GlobalConfig,
    UserNpmrc,
    Default,
}

/// Split engine-strict decision for root manifests vs installed dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedEngineStrict {
    /// Enforce workspace-root / project `engines.lpm` and `engines.node`.
    pub root: bool,
    /// Enforce dependency `engines.node` (abort required mismatches, skip optional mismatches).
    pub dependencies: bool,
    /// Highest-precedence source that decided this policy.
    pub source: EngineStrictSource,
}

impl ResolvedEngineStrict {
    pub const fn default_split() -> Self {
        Self {
            root: DEFAULT_ENGINE_STRICT,
            dependencies: false,
            source: EngineStrictSource::Default,
        }
    }

    pub const fn explicit(strict: bool, source: EngineStrictSource) -> Self {
        Self {
            root: strict,
            dependencies: strict,
            source,
        }
    }
}

/// Resolve the split `engine-strict` policy against the workspace root manifest,
/// optional project `.npmrc`, `~/.lpm/config.toml`, and user `.npmrc`.
pub fn resolve_policy(
    cli_no_engine_strict: bool,
    root_dir: Option<&Path>,
    root_pkg: &PackageJson,
) -> ResolvedEngineStrict {
    let global = GlobalConfig::load();
    resolve_policy_with_global(cli_no_engine_strict, root_dir, root_pkg, &global)
}

pub(crate) fn resolve_policy_with_global(
    cli_no_engine_strict: bool,
    root_dir: Option<&Path>,
    root_pkg: &PackageJson,
    global: &GlobalConfig,
) -> ResolvedEngineStrict {
    let home = dirs::home_dir();
    resolve_policy_with_global_and_home(
        cli_no_engine_strict,
        root_dir,
        root_pkg,
        global,
        home.as_deref(),
    )
}

fn resolve_policy_with_global_and_home(
    cli_no_engine_strict: bool,
    root_dir: Option<&Path>,
    root_pkg: &PackageJson,
    global: &GlobalConfig,
    home: Option<&Path>,
) -> ResolvedEngineStrict {
    if cli_no_engine_strict {
        return ResolvedEngineStrict::explicit(false, EngineStrictSource::CliFlag);
    }
    if let Some(lpm) = root_pkg.lpm.as_ref()
        && let Some(value) = lpm.engine_strict
    {
        return ResolvedEngineStrict::explicit(value, EngineStrictSource::PackageJson);
    }
    if let Some(value) = root_dir.and_then(NpmrcConfig::read_project_engine_strict) {
        return ResolvedEngineStrict::explicit(value, EngineStrictSource::ProjectNpmrc);
    }
    if let Some(value) = global.get_bool("engine-strict") {
        return ResolvedEngineStrict::explicit(value, EngineStrictSource::GlobalConfig);
    }
    if let Some(value) = NpmrcConfig::read_user_engine_strict(home) {
        return ResolvedEngineStrict::explicit(value, EngineStrictSource::UserNpmrc);
    }
    ResolvedEngineStrict::default_split()
}

/// Resolve root `engine-strict` against the workspace root manifest.
pub fn resolve_for_root(cli_no_engine_strict: bool, root_pkg: &PackageJson) -> EngineStrict {
    resolve_policy(cli_no_engine_strict, None, root_pkg).root
}

/// Resolve root `engine-strict` against the workspace root manifest and directory
/// (honoring project `.npmrc` when `root_dir` is provided).
pub fn resolve_for_root_in_dir(
    cli_no_engine_strict: bool,
    root_dir: &Path,
    root_pkg: &PackageJson,
) -> EngineStrict {
    resolve_policy(cli_no_engine_strict, Some(root_dir), root_pkg).root
}

pub(crate) fn resolve_for_root_with_global(
    cli_no_engine_strict: bool,
    root_pkg: &PackageJson,
    global: &GlobalConfig,
) -> EngineStrict {
    resolve_policy_with_global(cli_no_engine_strict, None, root_pkg, global).root
}

pub(crate) fn resolve_for_root_in_dir_with_global(
    cli_no_engine_strict: bool,
    root_dir: &Path,
    root_pkg: &PackageJson,
    global: &GlobalConfig,
) -> EngineStrict {
    resolve_policy_with_global(cli_no_engine_strict, Some(root_dir), root_pkg, global).root
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_workspace::{LpmConfig, PackageJson};
    use std::path::Path;
    use tempfile::tempdir;

    fn pkg_with_lpm(engine_strict: Option<bool>) -> PackageJson {
        PackageJson {
            lpm: Some(LpmConfig {
                engine_strict,
                ..LpmConfig::default()
            }),
            ..Default::default()
        }
    }

    fn pkg_without_lpm() -> PackageJson {
        PackageJson::default()
    }

    fn isolate_home<F: FnOnce(&Path)>(f: F) {
        let dir = tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "HOME",
            std::ffi::OsString::from(dir.path().to_str().unwrap()),
        )]);
        f(dir.path());
    }

    #[test]
    fn default_is_true_for_root_and_false_for_dependencies() {
        const { assert!(DEFAULT_ENGINE_STRICT) };
        let pkg = pkg_without_lpm();
        isolate_home(|_| {
            let resolved = resolve_policy(false, None, &pkg);
            assert!(resolved.root);
            assert!(!resolved.dependencies);
            assert_eq!(resolved.source, EngineStrictSource::Default);
        });
    }

    #[test]
    fn cli_no_engine_strict_wins_over_project_true() {
        let pkg = pkg_with_lpm(Some(true));
        isolate_home(|_| {
            let resolved = resolve_policy(true, None, &pkg);
            assert!(!resolved.root);
            assert!(!resolved.dependencies);
            assert_eq!(resolved.source, EngineStrictSource::CliFlag);
        });
    }

    #[test]
    fn project_true_enables_both_root_and_dependency_enforcement() {
        let pkg = pkg_with_lpm(Some(true));
        isolate_home(|_| {
            let resolved = resolve_policy(false, None, &pkg);
            assert!(resolved.root);
            assert!(resolved.dependencies);
            assert_eq!(resolved.source, EngineStrictSource::PackageJson);
        });
    }

    #[test]
    fn project_false_disables_both_root_and_dependency_enforcement() {
        let pkg = pkg_with_lpm(Some(false));
        isolate_home(|_| {
            let resolved = resolve_policy(false, None, &pkg);
            assert!(!resolved.root);
            assert!(!resolved.dependencies);
            assert_eq!(resolved.source, EngineStrictSource::PackageJson);
        });
    }

    #[test]
    fn project_npmrc_enables_and_disables_both_layers() {
        let project = tempdir().unwrap();
        let pkg = pkg_without_lpm();
        isolate_home(|_| {
            std::fs::write(project.path().join(".npmrc"), "engine-strict=true\n").unwrap();
            let on = resolve_policy(false, Some(project.path()), &pkg);
            assert!(on.root);
            assert!(on.dependencies);
            assert_eq!(on.source, EngineStrictSource::ProjectNpmrc);

            std::fs::write(project.path().join(".npmrc"), "engine-strict=false\n").unwrap();
            let off = resolve_policy(false, Some(project.path()), &pkg);
            assert!(!off.root);
            assert!(!off.dependencies);
            assert_eq!(off.source, EngineStrictSource::ProjectNpmrc);

            // package.json > lpm.engineStrict beats project .npmrc
            let pkg_override = pkg_with_lpm(Some(true));
            let overridden = resolve_policy(false, Some(project.path()), &pkg_override);
            assert!(overridden.root);
            assert!(overridden.dependencies);
            assert_eq!(overridden.source, EngineStrictSource::PackageJson);
        });
    }

    #[test]
    fn global_config_beats_user_npmrc_and_project_npmrc_beats_global_config() {
        let project = tempdir().unwrap();
        let pkg = pkg_without_lpm();
        isolate_home(|home| {
            std::fs::write(home.join(".npmrc"), "engine-strict=true\n").unwrap();
            let from_user_npmrc = resolve_policy(false, Some(project.path()), &pkg);
            assert!(from_user_npmrc.root);
            assert!(from_user_npmrc.dependencies);
            assert_eq!(from_user_npmrc.source, EngineStrictSource::UserNpmrc);

            std::fs::create_dir_all(home.join(".lpm")).unwrap();
            std::fs::write(home.join(".lpm/config.toml"), "engine-strict = false\n").unwrap();
            let from_global = resolve_policy(false, Some(project.path()), &pkg);
            assert!(!from_global.root);
            assert!(!from_global.dependencies);
            assert_eq!(from_global.source, EngineStrictSource::GlobalConfig);

            std::fs::write(project.path().join(".npmrc"), "engine-strict=true\n").unwrap();
            let from_project_npmrc = resolve_policy(false, Some(project.path()), &pkg);
            assert!(from_project_npmrc.root);
            assert!(from_project_npmrc.dependencies);
            assert_eq!(from_project_npmrc.source, EngineStrictSource::ProjectNpmrc);
        });
    }

    #[test]
    fn lpm_block_without_engine_strict_falls_through_to_default_split() {
        let pkg = pkg_with_lpm(None);
        isolate_home(|_| {
            let resolved = resolve_policy(false, None, &pkg);
            assert_eq!(resolved, ResolvedEngineStrict::default_split());
        });
    }

    #[test]
    fn deserializes_engine_strict_from_package_json_lpm_block() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"lpm":{"engineStrict":false}}"#,
        )
        .unwrap();
        let pkg = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        let strict = pkg.lpm.as_ref().and_then(|l| l.engine_strict);
        assert_eq!(
            strict,
            Some(false),
            "engineStrict must deserialize via serde"
        );
    }
}
