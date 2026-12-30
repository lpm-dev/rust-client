use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use lpm_common::{LpmError, LpmRoot};
use lpm_workspace::{DevEngineEntry, DevEngineOnFail, parse_dev_engines_package_manager};

use crate::commands::config::GlobalConfig;
use crate::package_manager_switch::{PackageManagerSwitchRequest, parse_expected_manifest_sha256};

pub const PM_ON_FAIL_KEY: &str = "pm-on-fail";
pub const PM_ON_FAIL_ENV: &str = "LPM_PM_ON_FAIL";

const KNOWN_FOREIGN_PMS: &[&str] = &["pnpm", "npm", "yarn", "bun"];

static PM_POLICY_CHECKED_IN_PROCESS: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmOnFailMode {
    Ignore,
    Warn,
    Error,
    Download,
}

impl PmOnFailMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Download => "download",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ignore" => Some(Self::Ignore),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "download" => Some(Self::Download),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfiguredPmOnFail {
    pub mode: PmOnFailMode,
    pub explicit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedPackageManagerTarget {
    Version {
        version: lpm_semver::Version,
        integrity_suffix: Option<String>,
    },
    Url(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPackageManagerSpec {
    pub name: String,
    pub target: ParsedPackageManagerTarget,
}

#[derive(Debug)]
pub enum PackageManagerCheckOutcome {
    Ok,
    Warn(String),
    Error(LpmError),
    Switch(PackageManagerSwitchRequest),
}

/// Fast-lane pre-screen avoiding JSON parsing and config I/O when `package.json`
/// declares neither `packageManager` nor `devEngines`. Includes `\\u` so JSON
/// unicode-escaped keys cannot bypass the scan.
#[inline]
pub fn raw_manifest_may_declare_package_manager(raw: &str) -> bool {
    raw.contains("\"packageManager\"") || raw.contains("\"devEngines\"") || raw.contains("\\u")
}

#[inline]
fn raw_manifest_may_declare_workspaces(raw: &str) -> bool {
    raw.contains("\"workspaces\"") || raw.contains("\\u")
}

fn read_regular_text_optional(path: &Path) -> Result<Option<String>, LpmError> {
    match lpm_common::read_text_regular_file_capped_with_metadata(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((raw, _)) => Ok(Some(raw)),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(LpmError::Config(error.to_string())),
    }
}

pub fn read_pm_on_fail_env() -> Result<Option<PmOnFailMode>, LpmError> {
    let raw = match std::env::var(PM_ON_FAIL_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(LpmError::Config(format!(
                "invalid `{PM_ON_FAIL_ENV}`: must be valid UTF-8 (`ignore`, `warn`, `error`, or `download`)"
            )));
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    PmOnFailMode::parse_str(trimmed).map(Some).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{PM_ON_FAIL_ENV}` value `{trimmed}`: expected `ignore`, `warn`, `error`, or `download`"
        ))
    })
}

pub fn read_pm_on_fail_from_table_scoped(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
    allow_download: bool,
) -> Result<Option<PmOnFailMode>, LpmError> {
    let Some(value) = table.get(PM_ON_FAIL_KEY) else {
        return Ok(None);
    };
    let parsed = match value {
        toml::Value::String(s) => PmOnFailMode::parse_str(s).ok_or_else(|| {
            let allowed = if allow_download {
                "`ignore`, `warn`, `error`, or `download`"
            } else {
                "`ignore`, `warn`, or `error`"
            };
            LpmError::Config(format!(
                "{}: `{PM_ON_FAIL_KEY}` must be {allowed}, got `{s}`",
                path.display()
            ))
        })?,
        other => {
            let allowed = if allow_download {
                "`ignore`, `warn`, `error`, or `download`"
            } else {
                "`ignore`, `warn`, or `error`"
            };
            return Err(LpmError::Config(format!(
                "{}: `{PM_ON_FAIL_KEY}` must be a string ({allowed}), got {other}",
                path.display()
            )));
        }
    };
    if parsed == PmOnFailMode::Download && !allow_download {
        return Err(LpmError::Config(format!(
            "{}: `{PM_ON_FAIL_KEY} = \"download\"` is a machine-global opt-in and cannot be enabled from a repository lpm.toml; set it in ~/.lpm/config.toml (`lpm config set pm-on-fail download`) or `{PM_ON_FAIL_ENV}=download`",
            path.display()
        )));
    }
    Ok(Some(parsed))
}

fn read_pm_on_fail_from_toml(
    path: &Path,
    allow_download: bool,
) -> Result<Option<PmOnFailMode>, LpmError> {
    let Some(raw) = read_regular_text_optional(path)? else {
        return Ok(None);
    };
    let table = if allow_download {
        let parsed: toml::Value = toml::from_str(&raw)
            .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;
        let toml::Value::Table(table) = parsed else {
            return Err(LpmError::Config(format!(
                "{} must be a TOML table at the top level",
                path.display()
            )));
        };
        table
    } else {
        lpm_cli_config::project_config::parse_and_validate_project_toml_str(&raw, path)?
    };
    read_pm_on_fail_from_table_scoped(&table, path, allow_download)
}

fn read_pm_on_fail_from_global(
    global: Option<&GlobalConfig>,
) -> Result<Option<PmOnFailMode>, LpmError> {
    let global_path = LpmRoot::from_env()?.root().join("config.toml");
    if let Some(cfg) = global {
        return read_pm_on_fail_from_table_scoped(cfg.table(), &global_path, true);
    }
    let cfg = GlobalConfig::load_checked()?;
    read_pm_on_fail_from_table_scoped(cfg.table(), &global_path, true)
}

/// Resolve the effective `pm-on-fail` policy using precedence:
///
/// 1. `LPM_PM_ON_FAIL` environment variable
/// 2. `./lpm.toml > pm-on-fail`
/// 3. Owning workspace root `lpm.toml > pm-on-fail` (if distinct)
/// 4. `~/.lpm/config.toml > pm-on-fail`
/// 5. Built-in default (`warn`, `explicit: false`)
pub fn resolve_configured_pm_on_fail(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    global: Option<&GlobalConfig>,
) -> Result<ConfiguredPmOnFail, LpmError> {
    if let Some(env_val) = read_pm_on_fail_env()? {
        return Ok(ConfiguredPmOnFail {
            mode: env_val,
            explicit: true,
        });
    }
    let project_toml_path = project_dir.join("lpm.toml");
    if let Some(project_val) = read_pm_on_fail_from_toml(&project_toml_path, false)? {
        if let Some(ws_root) = workspace_root
            && !lpm_workspace::is_same_directory(ws_root, project_dir)
        {
            lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(
                &project_toml_path,
                ws_root,
            );
        }
        return Ok(ConfiguredPmOnFail {
            mode: project_val,
            explicit: true,
        });
    }
    if let Some(ws_root) = workspace_root
        && !lpm_workspace::is_same_directory(ws_root, project_dir)
        && let Some(ws_val) = read_pm_on_fail_from_toml(&ws_root.join("lpm.toml"), false)?
    {
        return Ok(ConfiguredPmOnFail {
            mode: ws_val,
            explicit: true,
        });
    }
    if let Some(global_val) = read_pm_on_fail_from_global(global)? {
        return Ok(ConfiguredPmOnFail {
            mode: global_val,
            explicit: true,
        });
    }
    Ok(ConfiguredPmOnFail {
        mode: PmOnFailMode::Warn,
        explicit: false,
    })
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
    // Corepack allows `<name>@https://...` URLs for foreign package managers.
    if !name.eq_ignore_ascii_case("lpm")
        && (rest.starts_with("https://") || rest.starts_with("http://"))
    {
        return Ok(ParsedPackageManagerSpec {
            name: name.to_string(),
            target: ParsedPackageManagerTarget::Url(rest.to_string()),
        });
    }
    let (version_str, integrity_suffix) = match rest.split_once('+') {
        Some((ver, hash)) => {
            let hash_trimmed = hash.trim();
            if hash_trimmed.is_empty() {
                return Err(format!(
                    "packageManager {trimmed:?} has a trailing '+' without an integrity hash"
                ));
            }
            (ver, Some(hash_trimmed.to_string()))
        }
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
        target: ParsedPackageManagerTarget::Version {
            version,
            integrity_suffix,
        },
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
    range: &lpm_semver::StrictVersionReq,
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

fn effective_dev_engines_mode(
    manifest_on_fail: DevEngineOnFail,
    configured: ConfiguredPmOnFail,
) -> PmOnFailMode {
    if configured.explicit {
        match configured.mode {
            PmOnFailMode::Ignore => PmOnFailMode::Ignore,
            PmOnFailMode::Warn => match manifest_on_fail {
                DevEngineOnFail::Ignore => PmOnFailMode::Ignore,
                DevEngineOnFail::Warn | DevEngineOnFail::Error | DevEngineOnFail::Download => {
                    PmOnFailMode::Warn
                }
            },
            PmOnFailMode::Error => match manifest_on_fail {
                DevEngineOnFail::Ignore => PmOnFailMode::Ignore,
                DevEngineOnFail::Warn | DevEngineOnFail::Error | DevEngineOnFail::Download => {
                    PmOnFailMode::Error
                }
            },
            PmOnFailMode::Download => match manifest_on_fail {
                DevEngineOnFail::Ignore => PmOnFailMode::Ignore,
                DevEngineOnFail::Warn | DevEngineOnFail::Error | DevEngineOnFail::Download => {
                    PmOnFailMode::Download
                }
            },
        }
    } else {
        match manifest_on_fail {
            DevEngineOnFail::Ignore => PmOnFailMode::Ignore,
            DevEngineOnFail::Warn | DevEngineOnFail::Download => PmOnFailMode::Warn,
            DevEngineOnFail::Error => PmOnFailMode::Error,
        }
    }
}

fn apply_pm_on_fail(
    mode: PmOnFailMode,
    message: String,
    is_config_error: bool,
) -> PackageManagerCheckOutcome {
    match mode {
        PmOnFailMode::Ignore => PackageManagerCheckOutcome::Ok,
        PmOnFailMode::Warn => PackageManagerCheckOutcome::Warn(message),
        PmOnFailMode::Error | PmOnFailMode::Download => {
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
        companion_package_manager: Option<String>,
    },
    PackageManager(Result<String, String>),
}

struct ParsedManifestHeader {
    declaration: ManifestPmDeclaration,
    has_local_workspaces: bool,
}

fn extract_manifest_header(raw: &str) -> ParsedManifestHeader {
    if !raw_manifest_may_declare_package_manager(raw) && !raw_manifest_may_declare_workspaces(raw) {
        return ParsedManifestHeader {
            declaration: ManifestPmDeclaration::None,
            has_local_workspaces: false,
        };
    }
    // Parse via serde_json::Value so duplicate JSON keys follow the same
    // last-key-wins semantics as PackageJson instead of failing deserialization.
    let Ok(serde_json::Value::Object(map)) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(raw))
    else {
        return ParsedManifestHeader {
            declaration: ManifestPmDeclaration::None,
            has_local_workspaces: false,
        };
    };
    let has_local_workspaces = map.get("workspaces").is_some_and(|v| match v {
        serde_json::Value::Array(arr) => !arr.is_empty(),
        serde_json::Value::Object(obj) => obj
            .get("packages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| !arr.is_empty()),
        _ => false,
    });

    let (dev_entries, dev_invalid) = parse_dev_engines_package_manager(map.get("devEngines"));
    if !dev_invalid.is_empty() || !dev_entries.is_empty() {
        let companion_package_manager = map
            .get("packageManager")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        return ParsedManifestHeader {
            declaration: ManifestPmDeclaration::DevEngines {
                entries: dev_entries,
                invalid_fields: dev_invalid,
                companion_package_manager,
            },
            has_local_workspaces,
        };
    }
    let declaration = match map.get("packageManager") {
        None | Some(serde_json::Value::Null) => ManifestPmDeclaration::None,
        Some(serde_json::Value::String(s)) => ManifestPmDeclaration::PackageManager(Ok(s.clone())),
        Some(_) => ManifestPmDeclaration::PackageManager(Err(
            "packageManager must be a string".to_string()
        )),
    };
    ParsedManifestHeader {
        declaration,
        has_local_workspaces,
    }
}

enum DeclarationResolution {
    Satisfied,
    DevEnginesInvalid {
        reason: String,
        manifest_on_fail: DevEngineOnFail,
    },
    DevEnginesMismatch {
        entries: Vec<DevEngineEntry>,
        manifest_on_fail: DevEngineOnFail,
        companion_package_manager: Option<String>,
    },
    PackageManagerInvalid(String),
    PackageManagerLpmMismatch {
        raw: String,
        expected: lpm_semver::Version,
        integrity_suffix: Option<String>,
    },
    PackageManagerForeign {
        raw: String,
        name: String,
    },
}

/// Single shared classifier used for both zero-I/O satisfaction checks and full
/// diagnostic evaluation so the two paths cannot drift.
fn classify_declaration(
    declaration: ManifestPmDeclaration,
    current_version: &str,
    compat_version: &str,
) -> DeclarationResolution {
    match declaration {
        ManifestPmDeclaration::None => DeclarationResolution::Satisfied,
        ManifestPmDeclaration::DevEngines {
            entries,
            invalid_fields,
            companion_package_manager,
        } => {
            let manifest_on_fail = entries
                .last()
                .map_or(DevEngineOnFail::Error, |entry| entry.on_fail);
            if !invalid_fields.is_empty() {
                return DeclarationResolution::DevEnginesInvalid {
                    reason: invalid_fields.join("; "),
                    manifest_on_fail: DevEngineOnFail::Error,
                };
            }
            for entry in &entries {
                if entry.name.eq_ignore_ascii_case("lpm")
                    && let Some(spec) = entry.version.as_deref()
                    && lpm_semver::StrictVersionReq::parse(spec).is_err()
                {
                    return DeclarationResolution::DevEnginesInvalid {
                        reason: format!("invalid version range {spec:?} for `lpm`"),
                        manifest_on_fail: entry.on_fail,
                    };
                }
            }
            for entry in &entries {
                if !entry.name.eq_ignore_ascii_case("lpm") {
                    continue;
                }
                match entry.version.as_deref() {
                    None => return DeclarationResolution::Satisfied,
                    Some(spec) => {
                        if let Ok(range) = lpm_semver::StrictVersionReq::parse(spec)
                            && range_lpm_version_matches(&range, current_version, compat_version)
                        {
                            return DeclarationResolution::Satisfied;
                        }
                    }
                }
            }
            if manifest_on_fail == DevEngineOnFail::Ignore {
                return DeclarationResolution::Satisfied;
            }
            DeclarationResolution::DevEnginesMismatch {
                entries,
                manifest_on_fail,
                companion_package_manager,
            }
        }
        ManifestPmDeclaration::PackageManager(Err(reason)) => {
            DeclarationResolution::PackageManagerInvalid(reason)
        }
        ManifestPmDeclaration::PackageManager(Ok(raw)) => match parse_package_manager_spec(&raw) {
            Err(reason) => DeclarationResolution::PackageManagerInvalid(reason),
            Ok(parsed) => {
                if parsed.name.eq_ignore_ascii_case("lpm") {
                    match parsed.target {
                        ParsedPackageManagerTarget::Version {
                            version,
                            integrity_suffix,
                        } => {
                            if exact_lpm_version_matches(&version, current_version, compat_version)
                            {
                                DeclarationResolution::Satisfied
                            } else {
                                DeclarationResolution::PackageManagerLpmMismatch {
                                    raw,
                                    expected: version,
                                    integrity_suffix,
                                }
                            }
                        }
                        ParsedPackageManagerTarget::Url(_) => {
                            DeclarationResolution::PackageManagerInvalid(format!(
                                "packageManager {raw:?} has an unsupported URL target for `lpm`"
                            ))
                        }
                    }
                } else {
                    DeclarationResolution::PackageManagerForeign {
                        raw,
                        name: parsed.name,
                    }
                }
            }
        },
    }
}

fn is_exact_stable_semver(version: &lpm_semver::Version) -> bool {
    version.pre_str().is_empty() && version.build_str().is_empty()
}

/// Extracts an unambiguous exact stable `lpm@x.y.z` target from a
/// `devEngines.packageManager` entry list, if present.
fn exact_stable_lpm_pin_from_dev_engines(
    entries: &[DevEngineEntry],
) -> Option<lpm_semver::Version> {
    let mut exact_pins = Vec::new();
    for entry in entries {
        if !entry.name.eq_ignore_ascii_case("lpm") {
            continue;
        }
        let raw = entry.version.as_deref()?;
        let trimmed = raw.trim();
        let Ok(ver) = lpm_semver::Version::parse(trimmed) else {
            return None;
        };
        if !is_exact_stable_semver(&ver) {
            return None;
        }
        exact_pins.push(ver);
    }
    if exact_pins.len() == 1 {
        exact_pins.into_iter().next()
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct EvalContext<'a> {
    manifest_path: &'a Path,
    workspace_root: Option<&'a Path>,
    configured: ConfiguredPmOnFail,
    current_version: &'a str,
    compat_version: &'a str,
    offline: bool,
    json_output: bool,
    already_switched: Option<&'a str>,
    will_write_lockfile: bool,
}

const FOREIGN_LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "bun.lock",
];

fn dir_has_foreign_lockfile(dir: &Path) -> bool {
    FOREIGN_LOCKFILE_NAMES
        .iter()
        .any(|name| dir.join(name).exists())
}

fn foreign_lockfile_exists_for(manifest_path: &Path, workspace_root: Option<&Path>) -> bool {
    manifest_path.parent().is_some_and(dir_has_foreign_lockfile)
        || workspace_root.is_some_and(dir_has_foreign_lockfile)
}

fn foreign_pm_migration_hint(
    field_name: &str,
    migrated_lockfile_exists: bool,
    foreign_lockfile_exists: bool,
    will_write_lockfile: bool,
    silence_hint: &str,
) -> String {
    if migrated_lockfile_exists || !foreign_lockfile_exists {
        format!(
            "Update `{field_name}` in package.json to complete the migration to LPM, or {silence_hint}."
        )
    } else if will_write_lockfile {
        format!(
            "Run `lpm migrate --force` to import the existing lockfile and update `{field_name}`, or {silence_hint}."
        )
    } else {
        format!(
            "Run `lpm migrate` and update `{field_name}` to migrate this project to LPM, or {silence_hint}."
        )
    }
}

fn build_switch_outcome(
    target_version: lpm_semver::Version,
    integrity_suffix: Option<&str>,
    ctx: EvalContext<'_>,
) -> PackageManagerCheckOutcome {
    if let Some(switched) = ctx.already_switched {
        return PackageManagerCheckOutcome::Error(LpmError::PackageJson(format!(
            "refusing recursive packageManager auto-switch for {}: already switched via {}={switched}, currently running lpm {}, but manifest requires lpm@{target_version}",
            ctx.manifest_path.display(),
            lpm_common::child_env::LPM_PM_SWITCHED_ENV,
            ctx.current_version
        )));
    }
    if !is_exact_stable_semver(&target_version) {
        return PackageManagerCheckOutcome::Error(LpmError::PackageJson(format!(
            "cannot auto-switch to lpm@{target_version} declared in {}: auto-switching only supports exact stable releases (MAJOR.MINOR.PATCH)",
            ctx.manifest_path.display()
        )));
    }
    let expected_manifest_sha256 = match parse_expected_manifest_sha256(integrity_suffix) {
        Ok(value) => value,
        Err(error) => return PackageManagerCheckOutcome::Error(error),
    };
    PackageManagerCheckOutcome::Switch(PackageManagerSwitchRequest {
        target_version,
        expected_manifest_sha256,
        manifest_path: ctx.manifest_path.to_path_buf(),
        offline: ctx.offline,
        json_output: ctx.json_output,
    })
}

fn evaluate_classification(
    classification: DeclarationResolution,
    ctx: EvalContext<'_>,
) -> PackageManagerCheckOutcome {
    let manifest_path = ctx.manifest_path;
    let configured = ctx.configured;
    let current_version = ctx.current_version;
    let compat_version = ctx.compat_version;
    if configured.mode == PmOnFailMode::Ignore {
        return PackageManagerCheckOutcome::Ok;
    }
    const SILENCE_HINT: &str =
        "silence this check with `lpm config set pm-on-fail ignore` or `LPM_PM_ON_FAIL=ignore`";

    match classification {
        DeclarationResolution::Satisfied => PackageManagerCheckOutcome::Ok,
        DeclarationResolution::DevEnginesInvalid {
            reason,
            manifest_on_fail,
        } => {
            let mode = effective_dev_engines_mode(manifest_on_fail, configured);
            apply_pm_on_fail(
                mode,
                format!(
                    "invalid devEngines.packageManager in {}: {reason}. You can {SILENCE_HINT}.",
                    manifest_path.display()
                ),
                true,
            )
        }
        DeclarationResolution::DevEnginesMismatch {
            entries,
            manifest_on_fail,
            companion_package_manager,
        } => {
            let mode = effective_dev_engines_mode(manifest_on_fail, configured);
            if mode == PmOnFailMode::Ignore {
                return PackageManagerCheckOutcome::Ok;
            }
            if mode == PmOnFailMode::Download
                && let Some(target_version) = exact_stable_lpm_pin_from_dev_engines(&entries)
            {
                // Preserve any top-level `packageManager` integrity suffix when it
                // pins the same exact `lpm@x.y.z` release, and fail closed if a
                // companion `lpm@...` entry is malformed or pins a conflicting
                // integrity hash so declared SHA-256 constraints are never dropped.
                let companion_suffix = if let Some(raw_companion) =
                    companion_package_manager.as_deref()
                {
                    match parse_package_manager_spec(raw_companion) {
                        Ok(parsed) if parsed.name.eq_ignore_ascii_case("lpm") => {
                            match parsed.target {
                                ParsedPackageManagerTarget::Version {
                                    version,
                                    integrity_suffix,
                                } if version == target_version => integrity_suffix,
                                ParsedPackageManagerTarget::Version {
                                    version,
                                    integrity_suffix: Some(_),
                                } => {
                                    return PackageManagerCheckOutcome::Error(
                                        LpmError::PackageJson(format!(
                                            "conflicting integrity pin in {}: devEngines.packageManager targets lpm@{target_version}, while packageManager declares \"{raw_companion}\" (lpm@{version}) with an integrity hash",
                                            manifest_path.display()
                                        )),
                                    );
                                }
                                _ => None,
                            }
                        }
                        Ok(_) => None,
                        Err(reason) => {
                            let trimmed = raw_companion.trim();
                            let names_lpm = trimmed
                                .split_once('@')
                                .map_or(trimmed, |(name, _)| name.trim())
                                .eq_ignore_ascii_case("lpm")
                                || trimmed.split_once('+').is_some_and(|(name, _)| {
                                    name.trim().eq_ignore_ascii_case("lpm")
                                });
                            if names_lpm {
                                return PackageManagerCheckOutcome::Error(LpmError::PackageJson(
                                    format!(
                                        "invalid companion packageManager in {}: {reason}",
                                        manifest_path.display()
                                    ),
                                ));
                            }
                            None
                        }
                    }
                } else {
                    None
                };
                return build_switch_outcome(target_version, companion_suffix.as_deref(), ctx);
            }
            let effective_fallback_mode = if mode == PmOnFailMode::Download {
                if manifest_on_fail == DevEngineOnFail::Error {
                    PmOnFailMode::Error
                } else {
                    PmOnFailMode::Warn
                }
            } else {
                mode
            };
            let expected = format_dev_engine_entries(&entries);
            let migrated_lockfile_exists = manifest_path
                .with_file_name(lpm_lockfile::LOCKFILE_NAME)
                .exists()
                || ctx
                    .workspace_root
                    .is_some_and(|root| root.join(lpm_lockfile::LOCKFILE_NAME).exists());
            let hint = if has_only_known_foreign_pms(&entries) {
                let foreign_lockfile_exists = !migrated_lockfile_exists
                    && foreign_lockfile_exists_for(manifest_path, ctx.workspace_root);
                let will_write_lockfile =
                    ctx.will_write_lockfile && effective_fallback_mode != PmOnFailMode::Error;
                foreign_pm_migration_hint(
                    "devEngines.packageManager",
                    migrated_lockfile_exists,
                    foreign_lockfile_exists,
                    will_write_lockfile,
                    SILENCE_HINT,
                )
            } else if entries
                .iter()
                .any(|entry| entry.name.eq_ignore_ascii_case("lpm"))
            {
                let current_parsed = lpm_semver::Version::parse(compat_version)
                    .or_else(|_| lpm_semver::Version::parse(current_version));
                let upgrade_could_satisfy = entries.iter().any(|entry| {
                    entry.name.eq_ignore_ascii_case("lpm")
                        && entry.version.as_deref().is_none_or(|spec| {
                            lpm_semver::StrictVersionReq::parse(spec)
                                .ok()
                                .is_some_and(|req| {
                                    current_parsed
                                        .as_ref()
                                        .is_ok_and(|cur| req.allows_version_above(cur))
                                })
                        })
                });
                if upgrade_could_satisfy {
                    format!(
                        "Run `lpm self-update` or update devEngines.packageManager, or {SILENCE_HINT}."
                    )
                } else {
                    format!(
                        "Update `devEngines.packageManager` in package.json, or {SILENCE_HINT}."
                    )
                }
            } else {
                format!("You can {SILENCE_HINT}.")
            };
            let download_note = if mode == PmOnFailMode::Download {
                " (auto-switching requires an exact stable `lpm@x.y.z` pin)"
            } else if manifest_on_fail == DevEngineOnFail::Download
                && effective_fallback_mode == PmOnFailMode::Warn
            {
                " (devEngines.packageManager onFail=\"download\" is not enabled automatically; treating as warning)"
            } else {
                ""
            };
            let message = format!(
                "{} requires devEngines.packageManager {expected}, but you are running lpm {current_version}{download_note}. {hint}",
                manifest_path.display()
            );
            apply_pm_on_fail(effective_fallback_mode, message, false)
        }
        DeclarationResolution::PackageManagerInvalid(reason) => apply_pm_on_fail(
            configured.mode,
            format!(
                "invalid packageManager in {}: {reason}. You can {SILENCE_HINT}.",
                manifest_path.display()
            ),
            true,
        ),
        DeclarationResolution::PackageManagerLpmMismatch {
            raw,
            expected,
            integrity_suffix,
        } => {
            if configured.mode == PmOnFailMode::Download {
                return build_switch_outcome(expected, integrity_suffix.as_deref(), ctx);
            }
            let running_newer =
                lpm_semver::Version::parse(current_version).is_ok_and(|current| current > expected);
            let hint = if running_newer {
                format!(
                    "Update `packageManager` in package.json (for example to \"lpm@{compat_version}\"), or {SILENCE_HINT}."
                )
            } else {
                format!("Run `lpm self-update` to upgrade LPM, or {SILENCE_HINT}.")
            };
            let message = format!(
                "{} declares packageManager \"{raw}\", but you are running lpm {current_version}. {hint}",
                manifest_path.display()
            );
            apply_pm_on_fail(configured.mode, message, false)
        }
        DeclarationResolution::PackageManagerForeign { raw, name } => {
            let is_known_foreign = KNOWN_FOREIGN_PMS
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known));
            let effective_mode = if configured.mode == PmOnFailMode::Download {
                PmOnFailMode::Warn
            } else {
                configured.mode
            };
            let migrated_lockfile_exists = manifest_path
                .with_file_name(lpm_lockfile::LOCKFILE_NAME)
                .exists()
                || ctx
                    .workspace_root
                    .is_some_and(|root| root.join(lpm_lockfile::LOCKFILE_NAME).exists());
            let hint = if is_known_foreign {
                let foreign_lockfile_exists = !migrated_lockfile_exists
                    && foreign_lockfile_exists_for(manifest_path, ctx.workspace_root);
                let will_write_lockfile =
                    ctx.will_write_lockfile && effective_mode != PmOnFailMode::Error;
                foreign_pm_migration_hint(
                    "packageManager",
                    migrated_lockfile_exists,
                    foreign_lockfile_exists,
                    will_write_lockfile,
                    SILENCE_HINT,
                )
            } else {
                format!("You can {SILENCE_HINT}.")
            };
            let message = format!(
                "{} declares packageManager \"{raw}\", but you are running lpm {current_version}. {hint}",
                manifest_path.display()
            );
            apply_pm_on_fail(effective_mode, message, false)
        }
    }
}

fn canonical_manifest_marker(manifest_path: &Path) -> String {
    std::fs::canonicalize(manifest_path)
        .unwrap_or_else(|_| manifest_path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn emit_outcome(
    outcome: PackageManagerCheckOutcome,
    manifest_path: &Path,
) -> Result<Option<PackageManagerSwitchRequest>, LpmError> {
    match outcome {
        PackageManagerCheckOutcome::Ok => Ok(None),
        PackageManagerCheckOutcome::Warn(message) => {
            let marker = canonical_manifest_marker(manifest_path);
            let already_warned = std::env::var(lpm_runner::script::LPM_PM_POLICY_WARNED_ENV)
                .ok()
                .is_some_and(|prior| prior == marker);
            lpm_runner::script::set_pm_warned_marker(marker);
            if !already_warned {
                crate::output::warn(&message);
            }
            Ok(None)
        }
        PackageManagerCheckOutcome::Error(error) => Err(error),
        PackageManagerCheckOutcome::Switch(request) => Ok(Some(request)),
    }
}

fn nested_pm_translation_active() -> bool {
    std::env::var_os(lpm_runner::script::LPM_INTERNAL_NESTED_PM_TRANSLATED_ENV)
        .is_some_and(|v| v == "1")
}

/// Home-bounded lightweight check for whether any strict ancestor of `start_dir`
/// contains a workspace root indicator (`pnpm-workspace.yaml` or a `package.json`
/// containing `"workspaces"` / `\\u`). Avoids full workspace discovery on standalone
/// projects that have no ancestor workspace. Read errors on unrelated ancestors
/// return `true` so `resolve_workspace_ownership` handles them identically to the
/// normal workspace path.
fn ancestor_may_be_workspace_root(start_dir: &Path, home: Option<&Path>) -> bool {
    let canon_home = home.map(|h| std::fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));
    let canon_start = std::fs::canonicalize(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    let mut parent = start_dir.parent();
    while let Some(dir) = parent {
        if let Some(ref ch) = canon_home {
            let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            if canon_start != *ch && ch.starts_with(&canon_dir) {
                break;
            }
        }
        if dir.join("pnpm-workspace.yaml").symlink_metadata().is_ok() {
            return true;
        }
        match read_regular_text_optional(&dir.join("package.json")) {
            Ok(Some(raw)) if raw_manifest_may_declare_workspaces(&raw) => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
        parent = dir.parent();
    }
    false
}

fn dir_is_local_workspace_root(dir: &Path, has_local_workspaces: bool) -> bool {
    has_local_workspaces
        || (dir.join("pnpm-workspace.yaml").symlink_metadata().is_ok()
            && lpm_workspace::pnpm_workspace_has_packages(dir).unwrap_or(false))
}

/// Fast-lane packageManager check using the already-read `package.json` buffer.
///
/// Zero extra disk reads and zero config I/O when `package.json` declares neither
/// `packageManager` nor `devEngines`, or when its declaration is already satisfied.
pub fn enforce_on_install_fast_lane(
    cwd: &Path,
    pkg_content: Option<&str>,
    offline: bool,
    json_output: bool,
) -> Result<Option<PackageManagerSwitchRequest>, LpmError> {
    if nested_pm_translation_active() {
        PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
        return Ok(None);
    }
    if let Some(env_mode) = read_pm_on_fail_env()?
        && env_mode == PmOnFailMode::Ignore
    {
        PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
        return Ok(None);
    }
    let Some(raw) = pkg_content else {
        return Ok(None);
    };
    let header = extract_manifest_header(raw);
    let cwd_is_local_ws_root = dir_is_local_workspace_root(cwd, header.has_local_workspaces);

    if matches!(header.declaration, ManifestPmDeclaration::None) {
        if cwd_is_local_ws_root {
            PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
        }
        return Ok(None);
    }
    PM_POLICY_CHECKED_IN_PROCESS.store(true, Ordering::Relaxed);
    let current_version = crate::build_version::version();
    let compat_version = crate::build_version::engine_compatibility_version();
    let classification = classify_declaration(header.declaration, current_version, compat_version);
    if matches!(classification, DeclarationResolution::Satisfied) {
        return Ok(None);
    }
    let workspace_root = if cwd_is_local_ws_root {
        Some(cwd.to_path_buf())
    } else {
        let home = dirs::home_dir();
        if ancestor_may_be_workspace_root(cwd, home.as_deref()) {
            crate::verify_deps::resolve_workspace_ownership(cwd, false).0
        } else {
            None
        }
    };
    let configured = resolve_configured_pm_on_fail(cwd, workspace_root.as_deref(), None)?;
    let manifest_path = cwd.join("package.json");
    let already_switched = std::env::var_os(lpm_common::child_env::LPM_PM_SWITCHED_ENV)
        .map(|v| v.to_string_lossy().into_owned());
    let outcome = evaluate_classification(
        classification,
        EvalContext {
            manifest_path: &manifest_path,
            workspace_root: workspace_root.as_deref(),
            configured,
            current_version,
            compat_version,
            offline,
            json_output,
            already_switched: already_switched.as_deref(),
            will_write_lockfile: true,
        },
    );
    emit_outcome(outcome, &manifest_path)
}

/// Full dispatch gate enforcing `packageManager` and `devEngines.packageManager`
/// for project-scoped commands. Checks the nearest project `package.json` first,
/// then falls back to the owning workspace root manifest when the project
/// manifest declares neither field.
pub fn enforce_for_invocation_dir(
    invocation_dir: &Path,
    offline: bool,
    json_output: bool,
    will_write_lockfile: bool,
) -> Result<Option<PackageManagerSwitchRequest>, LpmError> {
    if PM_POLICY_CHECKED_IN_PROCESS.swap(true, Ordering::Relaxed) {
        return Ok(None);
    }
    if nested_pm_translation_active() {
        return Ok(None);
    }
    if let Some(env_mode) = read_pm_on_fail_env()?
        && env_mode == PmOnFailMode::Ignore
    {
        return Ok(None);
    }
    let home = dirs::home_dir();
    let config_root = lpm_workspace::find_project_config_root(invocation_dir, home.as_deref());
    // When `invocation_dir` sits in an `lpm.json`-only subdir, commands like
    // `lpm install` target the nearest ancestor `package.json` below `home`.
    let project_dir = match config_root {
        Some(dir) if dir.join("package.json").is_file() => dir,
        Some(dir) => {
            lpm_workspace::find_package_root(invocation_dir, home.as_deref()).unwrap_or(dir)
        }
        None => match lpm_workspace::find_package_root(invocation_dir, home.as_deref()) {
            Some(dir) => dir,
            None => return Ok(None),
        },
    };

    let project_manifest = project_dir.join("package.json");
    let project_raw = read_regular_text_optional(&project_manifest)?;
    let header = project_raw.as_deref().map_or(
        ParsedManifestHeader {
            declaration: ManifestPmDeclaration::None,
            has_local_workspaces: false,
        },
        extract_manifest_header,
    );
    let project_is_local_ws_root =
        dir_is_local_workspace_root(&project_dir, header.has_local_workspaces);

    let current_version = crate::build_version::version();
    let compat_version = crate::build_version::engine_compatibility_version();

    let (classification, active_manifest, workspace_root): (
        DeclarationResolution,
        PathBuf,
        Option<PathBuf>,
    ) = if !matches!(header.declaration, ManifestPmDeclaration::None) {
        let classification =
            classify_declaration(header.declaration, current_version, compat_version);
        if matches!(classification, DeclarationResolution::Satisfied) {
            return Ok(None);
        }
        let ws_root = if project_is_local_ws_root {
            Some(project_dir.clone())
        } else if ancestor_may_be_workspace_root(&project_dir, home.as_deref()) {
            crate::verify_deps::resolve_workspace_ownership(&project_dir, false).0
        } else {
            None
        };
        (classification, project_manifest, ws_root)
    } else {
        if project_is_local_ws_root {
            return Ok(None);
        }
        if !ancestor_may_be_workspace_root(&project_dir, home.as_deref()) {
            return Ok(None);
        }
        let Some(ws_root) = crate::verify_deps::resolve_workspace_ownership(&project_dir, false).0
        else {
            return Ok(None);
        };
        if lpm_workspace::is_same_directory(&ws_root, &project_dir) {
            return Ok(None);
        }
        let ws_manifest = ws_root.join("package.json");
        let Some(ws_raw) = read_regular_text_optional(&ws_manifest)? else {
            return Ok(None);
        };
        let ws_header = extract_manifest_header(&ws_raw);
        if matches!(ws_header.declaration, ManifestPmDeclaration::None) {
            return Ok(None);
        }
        let classification =
            classify_declaration(ws_header.declaration, current_version, compat_version);
        if matches!(classification, DeclarationResolution::Satisfied) {
            return Ok(None);
        }
        (classification, ws_manifest, Some(ws_root))
    };

    let configured = resolve_configured_pm_on_fail(&project_dir, workspace_root.as_deref(), None)?;
    let already_switched = std::env::var_os(lpm_common::child_env::LPM_PM_SWITCHED_ENV)
        .map(|v| v.to_string_lossy().into_owned());
    let outcome = evaluate_classification(
        classification,
        EvalContext {
            manifest_path: &active_manifest,
            workspace_root: workspace_root.as_deref(),
            configured,
            current_version,
            compat_version,
            offline,
            json_output,
            already_switched: already_switched.as_deref(),
            will_write_lockfile,
        },
    );
    emit_outcome(outcome, &active_manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_raw(
        raw: &str,
        configured: ConfiguredPmOnFail,
        current: &str,
        compat: &str,
    ) -> PackageManagerCheckOutcome {
        let header = extract_manifest_header(raw);
        let class = classify_declaration(header.declaration, current, compat);
        evaluate_classification(
            class,
            EvalContext {
                manifest_path: Path::new("package.json"),
                workspace_root: None,
                configured,
                current_version: current,
                compat_version: compat,
                offline: false,
                json_output: false,
                already_switched: None,
                will_write_lockfile: false,
            },
        )
    }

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
    fn parse_package_manager_spec_handles_corepack_integrity_urls_and_rejects_malformed() {
        let parsed = parse_package_manager_spec("pnpm@9.15.0+sha512.abcdef0123").unwrap();
        assert_eq!(parsed.name, "pnpm");
        assert_eq!(
            parsed.target,
            ParsedPackageManagerTarget::Version {
                version: lpm_semver::Version::parse("9.15.0").unwrap(),
                integrity_suffix: Some("sha512.abcdef0123".to_string()),
            }
        );

        let url =
            parse_package_manager_spec("yarn@https://repo.yarnpkg.com/3.2.3/yarn.cjs#sha224.abc")
                .unwrap();
        assert_eq!(url.name, "yarn");
        assert!(matches!(url.target, ParsedPackageManagerTarget::Url(_)));

        let lpm = parse_package_manager_spec("lpm@0.90.0").unwrap();
        assert_eq!(lpm.name, "lpm");
        assert_eq!(
            lpm.target,
            ParsedPackageManagerTarget::Version {
                version: lpm_semver::Version::parse("0.90.0").unwrap(),
                integrity_suffix: None,
            }
        );

        assert!(parse_package_manager_spec("").is_err());
        assert!(parse_package_manager_spec("lpm").is_err());
        assert!(parse_package_manager_spec("lpm@^0.90.0").is_err());
        assert!(parse_package_manager_spec("lpm@0.90.0+").is_err());
        assert!(parse_package_manager_spec("lpm@+sha256.abc").is_err());
        assert!(parse_package_manager_spec("@0.90.0").is_err());
    }

    #[test]
    fn evaluate_package_manager_matches_exact_and_nightly_compat_and_gives_direction_aware_hints() {
        let err_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Error,
            explicit: true,
        };
        let default_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: false,
        };
        let ignore_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Ignore,
            explicit: true,
        };

        assert!(matches!(
            eval_raw(
                r#"{"packageManager":"lpm@0.90.0"}"#,
                err_cfg,
                "0.90.0",
                "0.90.0"
            ),
            PackageManagerCheckOutcome::Ok
        ));
        assert!(matches!(
            eval_raw(
                r#"{"packageManager":"lpm@0.90.0"}"#,
                err_cfg,
                "0.91.0-nightly.20261217.1.abc",
                "0.90.0"
            ),
            PackageManagerCheckOutcome::Ok
        ));

        // Running newer LPM than pinned suggests updating package.json, NOT self-update.
        match eval_raw(
            r#"{"packageManager":"lpm@0.80.0"}"#,
            default_cfg,
            "0.90.0",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("Update `packageManager`"), "msg={msg}");
                assert!(!msg.contains("self-update"), "msg={msg}");
            }
            other => panic!("expected warning, got {other:?}"),
        }

        // Running older LPM than pinned suggests `lpm self-update`.
        match eval_raw(
            r#"{"packageManager":"lpm@0.95.0"}"#,
            default_cfg,
            "0.90.0",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("lpm self-update"), "msg={msg}");
            }
            other => panic!("expected warning, got {other:?}"),
        }

        match eval_raw(
            r#"{"packageManager":"pnpm@9.15.0"}"#,
            err_cfg,
            "0.90.0",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(msg)) => {
                assert!(msg.contains("pnpm@9.15.0"));
                assert!(msg.contains("Update `packageManager`"));
            }
            other => panic!("expected package_json error, got {other:?}"),
        }

        assert!(matches!(
            eval_raw(
                r#"{"packageManager":"pnpm@9.15.0"}"#,
                ignore_cfg,
                "0.90.0",
                "0.90.0"
            ),
            PackageManagerCheckOutcome::Ok
        ));
    }

    #[test]
    fn duplicate_json_keys_and_contradictory_ranges_cannot_bypass_enforcement() {
        let err_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Error,
            explicit: true,
        };
        let default_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: false,
        };

        // Duplicate packageManager keys (plain + unicode-escaped) must be evaluated, not skipped.
        let dup_raw = r#"{"packageManager":"pnpm@9.15.0","\u0070ackageManager":"pnpm@9.16.0"}"#;
        assert!(matches!(
            eval_raw(dup_raw, err_cfg, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // Contradictory range `>=99 <20` must NOT match 0.90.0.
        let contra_raw = r#"{"devEngines":{"packageManager":{"name":"lpm","version":">=99 <20"}}}"#;
        assert!(matches!(
            eval_raw(contra_raw, default_cfg, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));
    }

    #[test]
    fn explicit_pm_on_fail_overrides_dev_engines_on_fail_while_default_honors_manifest() {
        let default_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: false,
        };
        let explicit_warn = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: true,
        };
        let explicit_err = ConfiguredPmOnFail {
            mode: PmOnFailMode::Error,
            explicit: true,
        };

        let dev_err = r#"{"devEngines":{"packageManager":{"name":"lpm","version":">=99.0.0"}}}"#;
        assert!(matches!(
            eval_raw(dev_err, default_cfg, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));
        assert!(matches!(
            eval_raw(dev_err, explicit_warn, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Warn(_)
        ));

        let dev_warn = r#"{"devEngines":{"packageManager":{"name":"lpm","version":">=99.0.0","onFail":"warn"}}}"#;
        assert!(matches!(
            eval_raw(dev_warn, default_cfg, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Warn(_)
        ));
        assert!(matches!(
            eval_raw(dev_warn, explicit_err, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // Invalid range on an entry with onFail: "warn" respects warn instead of hard-failing.
        let bad_range_warn = r#"{"devEngines":{"packageManager":{"name":"lpm","version":"latest","onFail":"warn"}}}"#;
        assert!(matches!(
            eval_raw(bad_range_warn, default_cfg, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Warn(_)
        ));
    }

    #[test]
    fn evaluate_dev_engines_package_manager_uses_or_semantics_and_caps_download_at_warn() {
        let default_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: false,
        };
        let err_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Error,
            explicit: true,
        };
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
            eval_raw(dual_raw, err_cfg, "0.90.0", "0.90.0"),
            PackageManagerCheckOutcome::Ok
        ));

        let download_raw = r#"{
            "devEngines": {
                "packageManager": {"name": "lpm", "version": ">=99.0.0", "onFail": "download"}
            }
        }"#;
        match eval_raw(download_raw, default_cfg, "0.90.0", "0.90.0") {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("onFail=\"download\""));
                assert!(msg.contains("lpm@>=99.0.0"));
            }
            other => panic!("expected capped warning, got {other:?}"),
        }

        // Malformed devEngines.runtime does not produce a packageManager declaration.
        let runtime_only_invalid = r#"{"devEngines": {"runtime": 123}}"#;
        assert!(matches!(
            extract_manifest_header(runtime_only_invalid).declaration,
            ManifestPmDeclaration::None
        ));
    }

    #[test]
    fn hints_cover_bounded_future_ranges_nightly_compat_version_and_invalid_declarations() {
        let default_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: false,
        };

        // Bounded future ranges (exact, caret, tilde) and open future ranges suggest self-update.
        for range in ["0.95.0", "^0.95.0", "~1.2.0", ">=99.0.0"] {
            let raw = format!(
                r#"{{"devEngines":{{"packageManager":{{"name":"lpm","version":"{range}"}}}}}}"#
            );
            match eval_raw(&raw, default_cfg, "0.90.0", "0.90.0") {
                PackageManagerCheckOutcome::Error(LpmError::PackageJson(msg)) => {
                    assert!(
                        msg.contains("lpm self-update"),
                        "range {range} must suggest self-update: {msg}"
                    );
                }
                other => panic!("expected error for {range}, got {other:?}"),
            }
        }

        // Ranges strictly below current omit self-update.
        for range in ["<0.50.0", "^0.80.0", "0.80.0"] {
            let raw = format!(
                r#"{{"devEngines":{{"packageManager":{{"name":"lpm","version":"{range}"}}}}}}"#
            );
            match eval_raw(&raw, default_cfg, "0.90.0", "0.90.0") {
                PackageManagerCheckOutcome::Error(LpmError::PackageJson(msg)) => {
                    assert!(
                        !msg.contains("lpm self-update")
                            && msg.contains("Update `devEngines.packageManager`"),
                        "range {range} must suggest updating manifest: {msg}"
                    );
                }
                other => panic!("expected error for {range}, got {other:?}"),
            }
        }

        // Nightly running-newer hint suggests stable compat_version, not the nightly string.
        match eval_raw(
            r#"{"packageManager":"lpm@0.80.0"}"#,
            default_cfg,
            "0.91.0-nightly.20261217.1.abc",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("lpm@0.90.0"), "msg={msg}");
                assert!(!msg.contains("lpm@0.91.0-nightly"), "msg={msg}");
            }
            other => panic!("expected warning, got {other:?}"),
        }

        // Invalid declarations include the silence hint.
        match eval_raw(
            r#"{"packageManager":"lpm@invalid"}"#,
            default_cfg,
            "0.90.0",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("LPM_PM_ON_FAIL=ignore"), "msg={msg}");
            }
            other => panic!("expected warning, got {other:?}"),
        }
        match eval_raw(
            r#"{"devEngines":{"packageManager":123}}"#,
            default_cfg,
            "0.90.0",
            "0.90.0",
        ) {
            PackageManagerCheckOutcome::Error(LpmError::Config(msg)) => {
                assert!(msg.contains("LPM_PM_ON_FAIL=ignore"), "msg={msg}");
            }
            other => panic!("expected config error, got {other:?}"),
        }
    }

    #[test]
    fn pm_on_fail_download_is_rejected_in_repo_lpm_toml_and_allowed_in_global_config() {
        let mut table = toml::map::Map::new();
        table.insert(
            PM_ON_FAIL_KEY.to_string(),
            toml::Value::String("download".to_string()),
        );
        let repo_err =
            read_pm_on_fail_from_table_scoped(&table, Path::new("lpm.toml"), false).unwrap_err();
        assert!(
            repo_err.to_string().contains("machine-global opt-in"),
            "err={repo_err}"
        );
        assert_eq!(
            read_pm_on_fail_from_table_scoped(&table, Path::new("config.toml"), true).unwrap(),
            Some(PmOnFailMode::Download)
        );
    }

    #[test]
    fn pm_on_fail_download_switches_only_exact_stable_lpm_and_guards_recursion() {
        let download_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Download,
            explicit: true,
        };
        let eval_with = |raw: &str, switched: Option<&str>| {
            let header = extract_manifest_header(raw);
            let class = classify_declaration(header.declaration, "0.90.0", "0.90.0");
            evaluate_classification(
                class,
                EvalContext {
                    manifest_path: Path::new("package.json"),
                    workspace_root: None,
                    configured: download_cfg,
                    current_version: "0.90.0",
                    compat_version: "0.90.0",
                    offline: false,
                    json_output: false,
                    already_switched: switched,
                    will_write_lockfile: false,
                },
            )
        };

        // Exact stable packageManager triggers Switch.
        let sha256_hex = "a".repeat(64);
        match eval_with(
            &format!(r#"{{"packageManager":"lpm@0.91.0+sha256.{sha256_hex}"}}"#),
            None,
        ) {
            PackageManagerCheckOutcome::Switch(req) => {
                assert_eq!(req.target_version.to_string(), "0.91.0");
                assert_eq!(
                    req.expected_manifest_sha256.as_deref(),
                    Some(sha256_hex.as_str())
                );
            }
            other => panic!("expected Switch, got {other:?}"),
        }

        // Corepack +sha512 suffix is ignored while still triggering Switch.
        match eval_with(
            &format!(
                r#"{{"packageManager":"lpm@0.91.0+sha512.{}"}}"#,
                "b".repeat(128)
            ),
            None,
        ) {
            PackageManagerCheckOutcome::Switch(req) => {
                assert_eq!(req.target_version.to_string(), "0.91.0");
                assert_eq!(req.expected_manifest_sha256, None);
            }
            other => panic!("expected Switch, got {other:?}"),
        }

        // Prerelease packageManager fails closed instead of switching.
        assert!(matches!(
            eval_with(r#"{"packageManager":"lpm@0.91.0-nightly.1"}"#, None),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // Recursion guard refuses switching when LPM_PM_SWITCHED is already set.
        assert!(matches!(
            eval_with(r#"{"packageManager":"lpm@0.91.0"}"#, Some("0.91.0")),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // devEngines.packageManager with exact stable lpm triggers Switch and
        // preserves any companion top-level packageManager `+sha256` constraint.
        match eval_with(
            &format!(
                r#"{{"packageManager":"lpm@0.92.0+sha256.{sha256_hex}","devEngines":{{"packageManager":{{"name":"lpm","version":"0.92.0","onFail":"download"}}}}}}"#
            ),
            None,
        ) {
            PackageManagerCheckOutcome::Switch(req) => {
                assert_eq!(req.target_version.to_string(), "0.92.0");
                assert_eq!(
                    req.expected_manifest_sha256.as_deref(),
                    Some(sha256_hex.as_str())
                );
            }
            other => panic!("expected Switch with companion sha256, got {other:?}"),
        }

        // Unsupported integrity suffix fails closed instead of silently dropping the pin.
        assert!(matches!(
            eval_with(r#"{"packageManager":"lpm@0.92.0+sha384.deadbeef"}"#, None),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // Malformed companion packageManager (`lpm@0.92.0+`, `lpm @0.92.0+sha256...`) or
        // conflicting-version integrity hash fails closed alongside an exact devEngines pin;
        // non-ASCII malformed foreign companions (`lpé`, `🔥`) never panic on UTF-8 boundaries.
        assert!(matches!(
            eval_with(
                r#"{"packageManager":"lpm@0.92.0+","devEngines":{"packageManager":{"name":"lpm","version":"0.92.0","onFail":"download"}}}"#,
                None
            ),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));
        assert!(matches!(
            eval_with(
                &format!(
                    r#"{{"packageManager":"lpm @0.92.0+sha256.{sha256_hex}","devEngines":{{"packageManager":{{"name":"lpm","version":"0.92.0","onFail":"download"}}}}}}"#
                ),
                None
            ),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));
        for non_ascii_foreign in ["lpé", "🔥", "abé@1.0.0"] {
            assert!(matches!(
                eval_with(
                    &format!(
                        r#"{{"packageManager":"{non_ascii_foreign}","devEngines":{{"packageManager":{{"name":"lpm","version":"0.92.0","onFail":"download"}}}}}}"#
                    ),
                    None
                ),
                PackageManagerCheckOutcome::Switch(_)
            ));
        }
        assert!(matches!(
            eval_with(
                &format!(
                    r#"{{"packageManager":"lpm@0.92.1+sha256.{sha256_hex}","devEngines":{{"packageManager":{{"name":"lpm","version":"0.92.0","onFail":"download"}}}}}}"#
                ),
                None
            ),
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(_))
        ));

        // devEngines.packageManager with a range never auto-switches.
        assert!(matches!(
            eval_with(
                r#"{"devEngines":{"packageManager":{"name":"lpm","version":">=0.92.0","onFail":"download"}}}"#,
                None
            ),
            PackageManagerCheckOutcome::Warn(_)
        ));

        // Foreign PM never auto-switches (warns instead).
        assert!(matches!(
            eval_with(r#"{"packageManager":"pnpm@9.15.0"}"#, None),
            PackageManagerCheckOutcome::Warn(_)
        ));
    }

    #[test]
    fn foreign_pm_hint_reflects_foreign_lockfile_presence_and_lockfile_writing_commands() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("package.json");
        let raw = r#"{"packageManager":"pnpm@9.0.0"}"#;
        std::fs::write(&manifest_path, raw).unwrap();
        let warn_cfg = ConfiguredPmOnFail {
            mode: PmOnFailMode::Warn,
            explicit: false,
        };
        let eval = |will_write_lockfile: bool| {
            let header = extract_manifest_header(raw);
            let class = classify_declaration(header.declaration, "0.91.0", "0.91.0");
            evaluate_classification(
                class,
                EvalContext {
                    manifest_path: &manifest_path,
                    workspace_root: None,
                    configured: warn_cfg,
                    current_version: "0.91.0",
                    compat_version: "0.91.0",
                    offline: false,
                    json_output: false,
                    already_switched: None,
                    will_write_lockfile,
                },
            )
        };

        // Without any foreign lockfile, never suggest `lpm migrate` (which would fail with no lockfile found).
        match eval(true) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(
                    msg.contains("Update `packageManager`"),
                    "expected update hint without foreign lockfile, got: {msg}"
                );
                assert!(
                    !msg.contains("lpm migrate"),
                    "must not suggest lpm migrate when no foreign lockfile exists: {msg}"
                );
            }
            other => panic!("expected warning, got {other:?}"),
        }

        // With a foreign lockfile: read-only commands suggest `lpm migrate`, while
        // lockfile-writing commands (`lpm install`) suggest `lpm migrate --force`.
        std::fs::write(
            dir.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n",
        )
        .unwrap();
        match eval(false) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(
                    msg.contains("Run `lpm migrate` and update `packageManager`"),
                    "msg={msg}"
                );
            }
            other => panic!("expected warning, got {other:?}"),
        }
        match eval(true) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(
                    msg.contains("Run `lpm migrate --force` to import the existing lockfile"),
                    "msg={msg}"
                );
            }
            other => panic!("expected warning, got {other:?}"),
        }

        // When pm-on-fail=error blocks `lpm install`, no `lpm.lock` is written,
        // so the error must suggest `lpm migrate` (not `--force`).
        let header = extract_manifest_header(raw);
        let class = classify_declaration(header.declaration, "0.91.0", "0.91.0");
        match evaluate_classification(
            class,
            EvalContext {
                manifest_path: &manifest_path,
                workspace_root: None,
                configured: ConfiguredPmOnFail {
                    mode: PmOnFailMode::Error,
                    explicit: true,
                },
                current_version: "0.91.0",
                compat_version: "0.91.0",
                offline: false,
                json_output: false,
                already_switched: None,
                will_write_lockfile: true,
            },
        ) {
            PackageManagerCheckOutcome::Error(LpmError::PackageJson(msg)) => {
                assert!(
                    msg.contains("Run `lpm migrate` and update `packageManager`"),
                    "blocked install must suggest `lpm migrate` without --force, got: {msg}"
                );
                assert!(!msg.contains("--force"), "msg={msg}");
            }
            other => panic!("expected error, got {other:?}"),
        }

        // Once lpm.lock already exists, always suggest updating packageManager.
        std::fs::write(dir.path().join("lpm.lock"), "version = 1\n").unwrap();
        match eval(true) {
            PackageManagerCheckOutcome::Warn(msg) => {
                assert!(msg.contains("Update `packageManager`"), "msg={msg}");
                assert!(!msg.contains("lpm migrate"), "msg={msg}");
            }
            other => panic!("expected warning, got {other:?}"),
        }
    }
}
