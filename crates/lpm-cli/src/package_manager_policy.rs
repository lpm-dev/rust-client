use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use lpm_common::{LpmError, LpmRoot};
use lpm_workspace::{DevEngineEntry, DevEngineOnFail, parse_dev_engines_package_manager};

use crate::commands::config::GlobalConfig;

pub const PM_ON_FAIL_KEY: &str = "pm-on-fail";
pub const PM_ON_FAIL_ENV: &str = "LPM_PM_ON_FAIL";

const KNOWN_FOREIGN_PMS: &[&str] = &["pnpm", "npm", "yarn", "bun"];

static PM_POLICY_CHECKED_IN_PROCESS: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmOnFailMode {
    Ignore,
    Warn,
    Error,
}

impl PmOnFailMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ignore" => Some(Self::Ignore),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPackageManagerSpec {
    pub name: String,
    pub version: lpm_semver::Version,
    pub integrity_suffix: Option<String>,
}

#[derive(Debug)]
pub enum PackageManagerCheckOutcome {
    Ok,
    Warn(String),
    Error(LpmError),
}

#[derive(serde::Deserialize)]
struct PackageManagerManifestSlice {
    #[serde(default, rename = "packageManager")]
    package_manager: Option<serde_json::Value>,
    #[serde(default, rename = "devEngines")]
    dev_engines: Option<serde_json::Value>,
}

/// Fast-lane pre-screen avoiding JSON parsing and config I/O when `package.json`
/// declares neither `packageManager` nor `devEngines`. Includes `\\u` so JSON
/// unicode-escaped keys cannot bypass the scan.
#[inline]
pub fn raw_manifest_may_declare_package_manager(raw: &str) -> bool {
    raw.contains("\"packageManager\"") || raw.contains("\"devEngines\"") || raw.contains("\\u")
}

pub fn read_pm_on_fail_env() -> Result<Option<PmOnFailMode>, LpmError> {
    let raw = match std::env::var(PM_ON_FAIL_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(LpmError::Config(format!(
                "invalid `{PM_ON_FAIL_ENV}`: must be valid UTF-8 (`ignore`, `warn`, or `error`)"
            )));
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    PmOnFailMode::parse_str(trimmed).map(Some).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{PM_ON_FAIL_ENV}` value `{trimmed}`: expected `ignore`, `warn`, or `error`"
        ))
    })
}

pub fn read_pm_on_fail_from_table(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<Option<PmOnFailMode>, LpmError> {
    let Some(value) = table.get(PM_ON_FAIL_KEY) else {
        return Ok(None);
    };
    match value {
        toml::Value::String(s) => PmOnFailMode::parse_str(s).map(Some).ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `{PM_ON_FAIL_KEY}` must be `ignore`, `warn`, or `error`, got `{s}`",
                path.display()
            ))
        }),
        other => Err(LpmError::Config(format!(
            "{}: `{PM_ON_FAIL_KEY}` must be a string (`ignore`, `warn`, or `error`), got {other}",
            path.display()
        ))),
    }
}

fn read_pm_on_fail_from_toml(path: &Path) -> Result<Option<PmOnFailMode>, LpmError> {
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
    read_pm_on_fail_from_table(&table, path)
}

fn read_pm_on_fail_from_global(
    global: Option<&GlobalConfig>,
) -> Result<Option<PmOnFailMode>, LpmError> {
    let global_path = LpmRoot::from_env()?.root().join("config.toml");
    if let Some(cfg) = global {
        return read_pm_on_fail_from_table(cfg.table(), &global_path);
    }
    let cfg = GlobalConfig::load_checked()?;
    read_pm_on_fail_from_table(cfg.table(), &global_path)
}

/// Resolve the effective `pm-on-fail` policy using precedence:
///
/// 1. `LPM_PM_ON_FAIL` environment variable
/// 2. `./lpm.toml > pm-on-fail`
/// 3. Owning workspace root `lpm.toml > pm-on-fail` (if distinct)
/// 4. `~/.lpm/config.toml > pm-on-fail`
/// 5. Built-in default (`warn`)
pub fn resolve_pm_on_fail(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    global: Option<&GlobalConfig>,
) -> Result<PmOnFailMode, LpmError> {
    if let Some(env_val) = read_pm_on_fail_env()? {
        return Ok(env_val);
    }
    if let Some(project_val) = read_pm_on_fail_from_toml(&project_dir.join("lpm.toml"))? {
        return Ok(project_val);
    }
    if let Some(ws_root) = workspace_root
        && !lpm_workspace::is_same_directory(ws_root, project_dir)
        && let Some(ws_val) = read_pm_on_fail_from_toml(&ws_root.join("lpm.toml"))?
    {
        return Ok(ws_val);
    }
    if let Some(global_val) = read_pm_on_fail_from_global(global)? {
        return Ok(global_val);
    }
    Ok(PmOnFailMode::Warn)
}

pub fn parse_package_manager_spec(raw: &str) -> Result<ParsedPackageManagerSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("packageManager must be a non-empty \"<name>@<version>\" string".to_string());
    }
    let Some((name, rest)) = trimmed.split_once('@') else {
        return Err(format!(
            "packageManager {trimmed:?} must use the \"<name>@<version>\" format"
        ));
    };
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "packageManager {trimmed:?} has an invalid package manager name {name:?}"
        ));
    }
    let (version_str, integrity_suffix) = match rest.split_once('+') {
        Some((ver, hash)) if !hash.trim().is_empty() => (ver, Some(hash.trim().to_string())),
        Some((ver, _)) => (ver, None),
        None => (rest, None),
    };
    if version_str.is_empty() {
        return Err(format!(
            "packageManager {trimmed:?} is missing a semver version after '@'"
        ));
    }
    let version = lpm_semver::Version::parse(version_str).map_err(|_| {
        format!(
            "packageManager {trimmed:?} has invalid version {version_str:?} (expected an exact semver version like \"0.90.0\")"
        )
    })?;
    Ok(ParsedPackageManagerSpec {
        name: name.to_string(),
        version,
        integrity_suffix,
    })
}

fn exact_lpm_version_matches(
    expected: &lpm_semver::Version,
    current_version: &str,
    compat_version: &str,
) -> bool {
    if let Ok(current) = lpm_semver::Version::parse(current_version)
        && &current == expected
    {
        return true;
    }
    if !expected.is_prerelease()
        && current_version != compat_version
        && let Ok(compat) = lpm_semver::Version::parse(compat_version)
        && &compat == expected
    {
        return true;
    }
    false
}

fn range_lpm_version_matches(
    range: &lpm_semver::VersionReq,
    current_version: &str,
    compat_version: &str,
) -> bool {
    if let Ok(current) = lpm_semver::Version::parse(current_version)
        && range.matches(&current)
    {
        return true;
    }
    if current_version != compat_version
        && let Ok(compat) = lpm_semver::Version::parse(compat_version)
        && range.matches(&compat)
    {
        return true;
    }
    false
}

fn format_dev_engine_entries(entries: &[DevEngineEntry]) -> String {
    entries
        .iter()
        .map(|entry| match entry.version.as_deref() {
            Some(version) => format!("{}@{version}", entry.name),
            None => entry.name.clone(),
        })
        .collect::<Vec<_>>()
        .join(" or ")
}

fn has_only_known_foreign_pms(entries: &[DevEngineEntry]) -> bool {
    !entries.is_empty()
        && entries.iter().all(|entry| {
            KNOWN_FOREIGN_PMS
                .iter()
                .any(|known| entry.name.eq_ignore_ascii_case(known))
        })
}

fn apply_pm_on_fail(
    mode: PmOnFailMode,
    message: String,
    is_config_error: bool,
) -> PackageManagerCheckOutcome {
    match mode {
        PmOnFailMode::Ignore => PackageManagerCheckOutcome::Ok,
        PmOnFailMode::Warn => PackageManagerCheckOutcome::Warn(message),
        PmOnFailMode::Error => {
            let err = if is_config_error {
                LpmError::Config(message)
            } else {
                LpmError::PackageJson(message)
            };
            PackageManagerCheckOutcome::Error(err)
        }
    }
}

enum ManifestPmDeclaration {
    None,
    DevEngines {
        entries: Vec<DevEngineEntry>,
        invalid_fields: Vec<String>,
    },
    PackageManager(Result<String, String>),
}

fn extract_manifest_pm_declaration(raw: &str) -> ManifestPmDeclaration {
    if !raw_manifest_may_declare_package_manager(raw) {
        return ManifestPmDeclaration::None;
    }
    let Ok(slice) =
        serde_json::from_str::<PackageManagerManifestSlice>(lpm_common::strip_utf8_bom_str(raw))
    else {
        return ManifestPmDeclaration::None;
    };
    let (dev_entries, dev_invalid) = parse_dev_engines_package_manager(slice.dev_engines.as_ref());
    if !dev_invalid.is_empty() || !dev_entries.is_empty() {
        return ManifestPmDeclaration::DevEngines {
            entries: dev_entries,
            invalid_fields: dev_invalid,
        };
    }
    match slice.package_manager {
        None | Some(serde_json::Value::Null) => ManifestPmDeclaration::None,
        Some(serde_json::Value::String(s)) => ManifestPmDeclaration::PackageManager(Ok(s)),
        Some(_) => ManifestPmDeclaration::PackageManager(Err(
            "packageManager must be a string".to_string()
        )),
    }
}

fn declaration_is_satisfied(
    declaration: &ManifestPmDeclaration,
    current_version: &str,
    compat_version: &str,
) -> bool {
    match declaration {
        ManifestPmDeclaration::None => true,
        ManifestPmDeclaration::DevEngines {
            entries,
            invalid_fields,
        } => {
            if !invalid_fields.is_empty() {
                return false;
            }
            for entry in entries {
                if entry.name.eq_ignore_ascii_case("lpm")
                    && let Some(spec) = entry.version.as_deref()
                    && lpm_semver::VersionReq::parse(spec).is_err()
                {
                    return false;
                }
            }
            entries.iter().any(|entry| {
                entry.name.eq_ignore_ascii_case("lpm")
                    && match entry.version.as_deref() {
                        None => true,
                        Some(spec) => lpm_semver::VersionReq::parse(spec).is_ok_and(|range| {
                            range_lpm_version_matches(&range, current_version, compat_version)
                        }),
                    }
            })
        }
        ManifestPmDeclaration::PackageManager(Ok(raw)) => parse_package_manager_spec(raw)
            .is_ok_and(|parsed| {
                parsed.name.eq_ignore_ascii_case("lpm")
                    && exact_lpm_version_matches(&parsed.version, current_version, compat_version)
            }),
        ManifestPmDeclaration::PackageManager(Err(_)) => false,
    }
}

fn evaluate_declaration(
    declaration: ManifestPmDeclaration,
    manifest_path: &Path,
    pm_on_fail: PmOnFailMode,
    current_version: &str,
    compat_version: &str,
) -> PackageManagerCheckOutcome {
    if pm_on_fail == PmOnFailMode::Ignore {
        return PackageManagerCheckOutcome::Ok;
    }
    match declaration {
        ManifestPmDeclaration::None => PackageManagerCheckOutcome::Ok,
        ManifestPmDeclaration::DevEngines {
            entries,
            invalid_fields,
        } => {
            if !invalid_fields.is_empty() {
                return PackageManagerCheckOutcome::Error(LpmError::Config(format!(
                    "invalid devEngines.packageManager in {}: {}",
                    manifest_path.display(),
                    invalid_fields.join("; ")
                )));
            }
            for entry in &entries {
                if entry.name.eq_ignore_ascii_case("lpm")
                    && let Some(spec) = entry.version.as_deref()
                    && lpm_semver::VersionReq::parse(spec).is_err()
                {
                    return PackageManagerCheckOutcome::Error(LpmError::Config(format!(
                        "invalid devEngines.packageManager version range {spec:?} for `lpm` in {}",
                        manifest_path.display()
                    )));
                }
            }
            for entry in &entries {
                if !entry.name.eq_ignore_ascii_case("lpm") {
                    continue;
                }
                match entry.version.as_deref() {
                    None => return PackageManagerCheckOutcome::Ok,
                    Some(spec) => {
                        if let Ok(range) = lpm_semver::VersionReq::parse(spec)
                            && range_lpm_version_matches(&range, current_version, compat_version)
                        {
                            return PackageManagerCheckOutcome::Ok;
                        }
                    }
                }
            }
            let effective_on_fail = entries
                .last()
                .map_or(DevEngineOnFail::Error, |entry| entry.on_fail);
            if effective_on_fail == DevEngineOnFail::Ignore {
                return PackageManagerCheckOutcome::Ok;
            }
            let expected = format_dev_engine_entries(&entries);
            let hint = if has_only_known_foreign_pms(&entries) {
                "Run `lpm migrate` to migrate this project to LPM, or set `LPM_PM_ON_FAIL=ignore` to bypass."
            } else if entries
                .iter()
                .any(|entry| entry.name.eq_ignore_ascii_case("lpm"))
            {
                "Run `lpm self-update` to update LPM, or set `LPM_PM_ON_FAIL=ignore` to bypass."
            } else {
                "Set `LPM_PM_ON_FAIL=ignore` to bypass this check."
            };
            let download_note = if effective_on_fail == DevEngineOnFail::Download {
                " (devEngines.packageManager onFail=\"download\" is not enabled automatically; treating as warning)"
            } else {
                ""
            };
            let message = format!(
                "{} requires devEngines.packageManager {expected}, but you are running lpm {current_version}{download_note}. {hint}",
                manifest_path.display()
            );
            match effective_on_fail {
                DevEngineOnFail::Ignore => PackageManagerCheckOutcome::Ok,
                DevEngineOnFail::Warn | DevEngineOnFail::Download => {
                    PackageManagerCheckOutcome::Warn(message)
                }
                DevEngineOnFail::Error => {
                    PackageManagerCheckOutcome::Error(LpmError::PackageJson(message))
                }
            }
        }
        ManifestPmDeclaration::PackageManager(Err(reason)) => apply_pm_on_fail(
            pm_on_fail,
            format!(
                "invalid packageManager in {}: {reason}",
                manifest_path.display()
            ),
            true,
        ),
        ManifestPmDeclaration::PackageManager(Ok(raw)) => match parse_package_manager_spec(&raw) {
            Err(reason) => apply_pm_on_fail(
                pm_on_fail,
                format!(
                    "invalid packageManager in {}: {reason}",
                    manifest_path.display()
                ),
                true,
            ),
            Ok(parsed) => {
                if parsed.name.eq_ignore_ascii_case("lpm") {
                    if exact_lpm_version_matches(&parsed.version, current_version, compat_version) {
                        return PackageManagerCheckOutcome::Ok;
                    }
                    let message = format!(
                        "{} declares packageManager \"{raw}\", but you are running lpm {current_version}. Run `lpm self-update` or set `pm-on-fail = \"ignore\"` to silence this check.",
                        manifest_path.display()
                    );
                    apply_pm_on_fail(pm_on_fail, message, false)
                } else {
                    let is_known_foreign = KNOWN_FOREIGN_PMS
                        .iter()
                        .any(|known| parsed.name.eq_ignore_ascii_case(known));
                    let hint = if is_known_foreign {
                        "Run `lpm migrate` to migrate this project to LPM, or set `pm-on-fail = \"ignore\"` to silence this check."
                    } else {
                        "Set `pm-on-fail = \"ignore\"` to silence this check."
                    };
                    let message = format!(
                        "{} declares packageManager \"{raw}\", but you are running lpm {current_version}. {hint}",
                        manifest_path.display()
                    );
                    apply_pm_on_fail(pm_on_fail, message, false)
                }
            }
        },
    }
}

fn emit_outcome(outcome: PackageManagerCheckOutcome) -> Result<(), LpmError> {
    match outcome {
        PackageManagerCheckOutcome::Ok => Ok(()),
        PackageManagerCheckOutcome::Warn(message) => {
            crate::output::warn(&message);
            Ok(())
        }
        PackageManagerCheckOutcome::Error(error) => Err(error),
    }
}

/// Fast-lane packageManager check using the already-read `package.json` buffer.
///
/// Zero extra disk reads and zero config I/O when `package.json` declares neither
/// `packageManager` nor `devEngines`. Marks the process as checked only when a
/// declaration was evaluated (or `cwd` is a workspace root with none), so if a
/// workspace member falls through to the full CLI path its owning workspace root
/// is still checked.
pub fn enforce_on_install_fast_lane(
    cwd: &Path,
    pkg_content: Option<&str>,
    is_workspace_root: bool,
) -> Result<(), LpmError> {
    if let Some(env_mode) = read_pm_on_fail_env()?
        && env_mode == PmOnFailMode::Ignore
    {
        PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
        return Ok(());
    }
    let Some(raw) = pkg_content else {
        return Ok(());
    };
    let declaration = extract_manifest_pm_declaration(raw);
    if matches!(declaration, ManifestPmDeclaration::None) {
        if is_workspace_root {
            PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
        }
        return Ok(());
    }
    PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
    let current_version = crate::build_version::version();
    let compat_version = crate::build_version::engine_compatibility_version();
    if declaration_is_satisfied(&declaration, current_version, compat_version) {
        return Ok(());
    }
    let workspace_root = if is_workspace_root {
        Some(cwd.to_path_buf())
    } else {
        crate::verify_deps::resolve_workspace_ownership(cwd, false).0
    };
    let pm_on_fail = resolve_pm_on_fail(cwd, workspace_root.as_deref(), None)?;
    let manifest_path = cwd.join("package.json");
    let outcome = evaluate_declaration(
        declaration,
        &manifest_path,
        pm_on_fail,
        current_version,
        compat_version,
    );
    emit_outcome(outcome)
}

/// Full dispatch gate enforcing `packageManager` and `devEngines.packageManager`
/// for all non-bypassed commands (sync and async). Checks the nearest project
/// manifest first, then falls back to the owning workspace root manifest when
/// the project manifest declares neither field.
pub fn enforce_for_invocation_dir(invocation_dir: &Path) -> Result<(), LpmError> {
    if PM_POLICY_CHECKED_IN_PROCESS.swap(true, Ordering::Relaxed) {
        return Ok(());
    }
    if let Some(env_mode) = read_pm_on_fail_env()?
        && env_mode == PmOnFailMode::Ignore
    {
        return Ok(());
    }
    let home = dirs::home_dir();
    let Some(project_dir) =
        lpm_workspace::find_project_config_root(invocation_dir, home.as_deref())
    else {
        return Ok(());
    };

    let project_manifest = project_dir.join("package.json");
    let project_raw = lpm_common::read_text_file_capped(
        &project_manifest,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok();

    let project_decl = project_raw
        .as_deref()
        .map_or(ManifestPmDeclaration::None, extract_manifest_pm_declaration);

    let current_version = crate::build_version::version();
    let compat_version = crate::build_version::engine_compatibility_version();
    let (active_decl, active_manifest, workspace_root): (
        ManifestPmDeclaration,
        PathBuf,
        Option<PathBuf>,
    ) = if !matches!(project_decl, ManifestPmDeclaration::None) {
        if declaration_is_satisfied(&project_decl, current_version, compat_version) {
            return Ok(());
        }
        let ws_root = if project_raw
            .as_deref()
            .is_some_and(crate::install_state::is_workspace_root_content)
            || crate::install_state::has_pnpm_workspace_yaml(&project_dir)
        {
            Some(project_dir.clone())
        } else {
            crate::verify_deps::resolve_workspace_ownership(&project_dir, false).0
        };
        (project_decl, project_manifest, ws_root)
    } else {
        let project_is_ws_root = project_raw
            .as_deref()
            .is_some_and(crate::install_state::is_workspace_root_content)
            || crate::install_state::has_pnpm_workspace_yaml(&project_dir);
        if project_is_ws_root {
            return Ok(());
        }
        let Some(ws_root) = crate::verify_deps::resolve_workspace_ownership(&project_dir, false).0
        else {
            return Ok(());
        };
        if lpm_workspace::is_same_directory(&ws_root, &project_dir) {
            return Ok(());
        }
        let ws_manifest = ws_root.join("package.json");
        let Ok(ws_raw) =
            lpm_common::read_text_file_capped(&ws_manifest, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        else {
            return Ok(());
        };
        let ws_decl = extract_manifest_pm_declaration(&ws_raw);
        if matches!(ws_decl, ManifestPmDeclaration::None)
            || declaration_is_satisfied(&ws_decl, current_version, compat_version)
        {
            return Ok(());
        }
        (ws_decl, ws_manifest, Some(ws_root))
    };

    let pm_on_fail = resolve_pm_on_fail(&project_dir, workspace_root.as_deref(), None)?;
    let outcome = evaluate_declaration(
        active_decl,
        &active_manifest,
        pm_on_fail,
        current_version,
        compat_version,
    );
    emit_outcome(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_prescreen_matches_plain_and_unicode_escaped_keys() {
        assert!(!raw_manifest_may_declare_package_manager(
            r#"{"name":"app","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}"#
        ));
        assert!(raw_manifest_may_declare_package_manager(
            r#"{"name":"app","packageManager":"lpm@0.90.0"}"#
        ));
        assert!(raw_manifest_may_declare_package_manager(
            r#"{"name":"app","devEngines":{"packageManager":{"name":"lpm"}}}"#
        ));
        assert!(raw_manifest_may_declare_package_manager(
            r#"{"name":"app","\u0070ackageManager":"pnpm@9.15.0"}"#
        ));
    }

    #[test]
    fn parse_package_manager_spec_handles_corepack_integrity_and_rejects_malformed() {
        let parsed = parse_package_manager_spec("pnpm@9.15.0+sha512.abcdef0123").unwrap();
        assert_eq!(parsed.name, "pnpm");
        assert_eq!(
            parsed.version,
            lpm_semver::Version::parse("9.15.0").unwrap()
        );
        assert_eq!(
            parsed.integrity_suffix.as_deref(),
            Some("sha512.abcdef0123")
        );

        let lpm = parse_package_manager_spec("lpm@0.90.0").unwrap();
        assert_eq!(lpm.name, "lpm");
        assert_eq!(lpm.version, lpm_semver::Version::parse("0.90.0").unwrap());
        assert_eq!(lpm.integrity_suffix, None);

        assert!(parse_package_manager_spec("").is_err());
        assert!(parse_package_manager_spec("lpm").is_err());
        assert!(parse_package_manager_spec("lpm@^0.90.0").is_err());
        assert!(parse_package_manager_spec("lpm@+sha256.abc").is_err());
        assert!(parse_package_manager_spec("@0.90.0").is_err());
    }

    #[test]
    fn evaluate_package_manager_matches_exact_and_nightly_compat_and_warns_or_errors() {
        let manifest = Path::new("package.json");
        let decl = extract_manifest_pm_declaration(r#"{"packageManager":"lpm@0.90.0"}"#);
        assert!(matches!(
            evaluate_declaration(decl, manifest, PmOnFailMode::Error, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Ok
        ));

        let decl = extract_manifest_pm_declaration(r#"{"packageManager":"lpm@0.90.0"}"#);
        assert!(matches!(
            evaluate_declaration(
                decl,
                manifest,
                PmOnFailMode::Error,
                "0.91.0-nightly.20261217.1.abc",
                "0.90.0"
            ),
            PackageManagerCheckOutcome::Ok
        ));

        let decl = extract_manifest_pm_declaration(r#"{"packageManager":"pnpm@9.15.0"}"#);
        match evaluate_declaration(decl, manifest, PmOnFailMode::Warn, "0.90.0", "0.90.0") {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("pnpm@9.15.0"));
                assert!(msg.contains("lpm migrate"));
            }
            other => panic!("expected warning, got {other:?}"),
        }

        let decl = extract_manifest_pm_declaration(r#"{"packageManager":"pnpm@9.15.0"}"#);
        match evaluate_declaration(decl, manifest, PmOnFailMode::Error, "0.90.0", "0.90.0") {
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(msg)) => {
                assert!(msg.contains("pnpm@9.15.0"));
            }
            other => panic!("expected engine error, got {other:?}"),
        }

        let decl = extract_manifest_pm_declaration(r#"{"packageManager":"pnpm@9.15.0"}"#);
        assert!(matches!(
            evaluate_declaration(decl, manifest, PmOnFailMode::Ignore, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Ok
        ));
    }

    #[test]
    fn evaluate_dev_engines_package_manager_uses_or_semantics_and_caps_download_at_warn() {
        let manifest = Path::new("package.json");
        // Dual-PM array allowing pnpm or lpm >=0.90.0 passes even when packageManager says pnpm.
        let dual_raw = r#"{
            "packageManager": "pnpm@9.15.0",
            "devEngines": {
                "packageManager": [
                    {"name": "pnpm", "version": "^9.0.0"},
                    {"name": "lpm", "version": ">=0.90.0"}
                ]
            }
        }"#;
        assert!(matches!(
            evaluate_declaration(
                extract_manifest_pm_declaration(dual_raw),
                manifest,
                PmOnFailMode::Error,
                "0.90.0",
                "0.90.0"
            ),
            PackageManagerCheckOutcome::Ok
        ));

        // Repo onFail: "download" caps safely at warn.
        let download_raw = r#"{
            "devEngines": {
                "packageManager": {"name": "lpm", "version": ">=99.0.0", "onFail": "download"}
            }
        }"#;
        match evaluate_declaration(
            extract_manifest_pm_declaration(download_raw),
            manifest,
            PmOnFailMode::Warn,
            "0.90.0",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("onFail=\"download\""));
                assert!(msg.contains("lpm@>=99.0.0"));
            }
            other => panic!("expected capped warning, got {other:?}"),
        }

        // Default onFail on devEngines.packageManager is error.
        let error_raw = r#"{
            "devEngines": {
                "packageManager": {"name": "lpm", "version": ">=99.0.0"}
            }
        }"#;
        assert!(matches!(
            evaluate_declaration(
                extract_manifest_pm_declaration(error_raw),
                manifest,
                PmOnFailMode::Warn,
                "0.90.0",
                "0.90.0",
            ),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // Malformed devEngines.runtime does not break packageManager evaluation.
        let runtime_only_invalid = r#"{"devEngines": {"runtime": 123}}"#;
        assert!(matches!(
            extract_manifest_pm_declaration(runtime_only_invalid),
            ManifestPmDeclaration::None
        ));
    }

    #[test]
    fn unicode_escaped_package_manager_key_is_caught_by_prescreen_and_evaluated() {
        let manifest = Path::new("package.json");
        let raw = r#"{"\u0070ackageManager":"pnpm@9.15.0"}"#;
        assert!(raw_manifest_may_declare_package_manager(raw));
        let decl = extract_manifest_pm_declaration(raw);
        assert!(matches!(
            evaluate_declaration(decl, manifest, PmOnFailMode::Error, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));
    }
}
