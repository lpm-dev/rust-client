use super::prelude::*;
use super::types::ManagedProtectionAction;

pub(super) const MIN_LPM_VERSION_POLICY_KEY: &str = "min-lpm-version";

#[cfg(any(debug_assertions, test, feature = "test-support"))]
fn managed_policy_path_override() -> Option<PathBuf> {
    if !(cfg!(debug_assertions) || crate::test_overrides_enabled()) {
        return None;
    }
    std::env::var(SECURITY_POLICY_PATH_ENV)
        .ok()
        .filter(|path| !path.trim().is_empty())
        .map(PathBuf::from)
}

#[cfg(not(any(debug_assertions, test, feature = "test-support")))]
fn managed_policy_path_override() -> Option<PathBuf> {
    None
}

pub fn managed_policy_path() -> PathBuf {
    if let Some(path) = managed_policy_path_override() {
        return path;
    }
    PathBuf::from(DEFAULT_SECURITY_POLICY_PATH)
}

pub(super) fn managed_policy_error(path: &Path, message: impl Into<String>) -> LpmError {
    LpmError::Config(format!(
        "managed security policy {} {}",
        path.display(),
        message.into()
    ))
}

fn managed_protection_status(
    path: &Path,
    policy: Option<ManagedPolicy>,
) -> ManagedProtectionStatus {
    let firewall_mode = policy
        .as_ref()
        .and_then(|policy| policy.firewall_mode)
        .map(|mode| mode.as_str().to_string());
    ManagedProtectionStatus {
        path: path.display().to_string(),
        active: firewall_mode.as_deref().is_some_and(|mode| mode != "off"),
        firewall_mode,
        managed_policy: policy.map(|policy| policy.status),
    }
}

pub fn load_managed_protection_status() -> Result<ManagedProtectionStatus, LpmError> {
    let path = managed_policy_path();
    let policy = load_managed_policy()?;
    Ok(managed_protection_status(&path, policy))
}

#[cfg(all(unix, any(test, not(debug_assertions))))]
fn canonical_policy_path(path: &Path, default_path: &Path) -> Result<PathBuf, LpmError> {
    let canonical = std::fs::canonicalize(path)
        .map_err(|err| privileged_policy_io_error(path, "resolve", err))?;
    let canonical_default = std::fs::canonicalize(default_path)
        .map_err(|err| privileged_policy_io_error(default_path, "resolve", err))?;
    if canonical != canonical_default {
        return Err(managed_policy_error(
            path,
            format!("must resolve to {}", default_path.display()),
        ));
    }
    Ok(canonical)
}

#[cfg(all(unix, any(test, not(debug_assertions))))]
fn canonical_policy_parent(path: &Path, default_path: &Path) -> Result<PathBuf, LpmError> {
    let Some(parent) = path.parent() else {
        return Err(managed_policy_error(
            path,
            "must have a managed parent directory",
        ));
    };
    let Some(default_parent) = default_path.parent() else {
        return Err(managed_policy_error(
            default_path,
            "must have a managed parent directory",
        ));
    };
    let Some(file_name) = path.file_name() else {
        return Err(managed_policy_error(path, "must have a managed file name"));
    };
    let Some(default_file_name) = default_path.file_name() else {
        return Err(managed_policy_error(
            default_path,
            "must have a managed file name",
        ));
    };

    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|err| privileged_policy_io_error(path, "resolve parent of", err))?;
    let canonical_default_parent = std::fs::canonicalize(default_parent)
        .map_err(|err| privileged_policy_io_error(default_path, "resolve parent of", err))?;
    let canonical_path = canonical_parent.join(file_name);
    let canonical_default_path = canonical_default_parent.join(default_file_name);
    if canonical_path != canonical_default_path {
        return Err(managed_policy_error(
            path,
            format!("must resolve to {}", default_path.display()),
        ));
    }
    Ok(canonical_parent)
}

#[cfg(all(unix, not(any(debug_assertions, test))))]
fn validate_managed_policy_parent_authority(path: &Path) -> Result<(), LpmError> {
    if crate::test_overrides_enabled() {
        return Ok(());
    }
    let default_path = Path::new(DEFAULT_SECURITY_POLICY_PATH);
    let parent = canonical_policy_parent(path, default_path)?;
    let mut current = Some(parent.as_path());
    while let Some(dir) = current {
        validate_root_owned_path(dir, true)?;
        current = dir.parent();
    }
    Ok(())
}

#[cfg(all(windows, not(any(debug_assertions, test))))]
fn validate_managed_policy_parent_authority(path: &Path) -> Result<(), LpmError> {
    if crate::test_overrides_enabled() {
        return Ok(());
    }
    let default_path = PathBuf::from(DEFAULT_SECURITY_POLICY_PATH);
    if path != default_path {
        return Err(managed_policy_error(
            path,
            format!("must resolve to {}", DEFAULT_SECURITY_POLICY_PATH),
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(managed_policy_error(
            path,
            "must have a managed parent directory",
        ));
    };
    validate_windows_admin_owned_path(parent, true)
}

#[cfg(any(debug_assertions, test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "debug/test stub must preserve the fallible production signature"
)]
fn validate_managed_policy_parent_authority(_path: &Path) -> Result<(), LpmError> {
    Ok(())
}

fn privileged_policy_io_error(path: &Path, action: &str, err: std::io::Error) -> LpmError {
    LpmError::Config(format!(
        "could not {action} managed security policy {}: {err}",
        path.display()
    ))
}

/// The Windows policy directory's owner and DACL: owned by the
/// Administrators, full control for SYSTEM and the Administrators, and
/// reading what is inside for other users, whose LPM applies the policy.
/// Nothing comes from `C:\ProgramData`, whose default entries let any user
/// add and change files in a folder made there.
#[cfg(all(windows, any(test, not(debug_assertions))))]
const WINDOWS_POLICY_DIRECTORY_SECURITY: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

fn ensure_policy_parent_for_write(path: &Path) -> Result<(), LpmError> {
    #[cfg(all(windows, not(any(debug_assertions, test))))]
    if !crate::test_overrides_enabled() {
        reclaim_windows_policy_location(path, true)?;
        return validate_managed_policy_parent_authority(path);
    }
    let Some(parent) = path.parent() else {
        return Err(managed_policy_error(
            path,
            "must have a managed parent directory",
        ));
    };
    #[cfg(unix)]
    let parent_existed = parent.exists();
    std::fs::create_dir_all(parent)
        .map_err(|err| privileged_policy_io_error(path, "prepare", err))?;
    #[cfg(unix)]
    if !parent_existed {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))
            .map_err(|err| privileged_policy_io_error(path, "secure parent for", err))?;
    }
    validate_managed_policy_parent_authority(path)
}

/// How many times the helper moves aside something that keeps appearing
/// where the policy directory goes, before it gives up.
#[cfg(all(windows, any(test, not(debug_assertions))))]
const WINDOWS_POLICY_DIRECTORY_ATTEMPTS: usize = 4;

/// Before the privileged helper reads or writes the policy on Windows,
/// where any user can make `C:\ProgramData\lpm` before an administrator
/// does: moves aside a policy directory or policy file that doesn't pass
/// the policy's own checks — LPM never applied a policy from it — and,
/// with `create`, makes the directory where there is none. The directory
/// is made in place under the Administrators, never taken over, so no one
/// else ever had a handle on it; moving aside leaves any handle on the old
/// one with it.
#[cfg(all(windows, any(test, not(debug_assertions))))]
fn reclaim_windows_policy_location(path: &Path, create: bool) -> Result<(), LpmError> {
    let Some(parent) = path.parent() else {
        return Err(managed_policy_error(
            path,
            "must have a managed parent directory",
        ));
    };
    let mut trusted = false;
    for attempt in 0..=WINDOWS_POLICY_DIRECTORY_ATTEMPTS {
        match windows_policy_entry(parent, true) {
            WindowsPolicyEntry::Trusted => {
                trusted = true;
                break;
            }
            WindowsPolicyEntry::Missing if !create => return Ok(()),
            // The last look only says whether the last action worked.
            _ if attempt == WINDOWS_POLICY_DIRECTORY_ATTEMPTS => {}
            WindowsPolicyEntry::Missing => {
                match lpm_common::owner_only::create_directory_in_place(
                    parent,
                    WINDOWS_POLICY_DIRECTORY_SECURITY,
                ) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => {
                        return Err(privileged_policy_io_error(
                            path,
                            "create the directory of",
                            error,
                        ));
                    }
                }
            }
            WindowsPolicyEntry::Untrusted => set_aside_windows_policy_entry(path, parent)?,
        }
    }
    if !trusted {
        return Err(managed_policy_error(
            parent,
            "kept being replaced while LPM made it; stop whatever is creating it and try again",
        ));
    }
    if windows_policy_entry(path, false) == WindowsPolicyEntry::Untrusted {
        set_aside_windows_policy_entry(path, path)?;
    }
    Ok(())
}

#[cfg(all(windows, any(test, not(debug_assertions))))]
#[derive(Debug, PartialEq, Eq)]
enum WindowsPolicyEntry {
    Missing,
    /// Passes the checks LPM makes before it applies a policy.
    Trusted,
    Untrusted,
}

/// What is at `path`, the policy directory (`directory`) or the policy.
#[cfg(all(windows, any(test, not(debug_assertions))))]
fn windows_policy_entry(path: &Path, directory: bool) -> WindowsPolicyEntry {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => WindowsPolicyEntry::Missing,
        _ if validate_windows_admin_owned_path(path, directory).is_ok() => {
            WindowsPolicyEntry::Trusted
        }
        _ => WindowsPolicyEntry::Untrusted,
    }
}

/// Renames `entry`, the policy or its directory, to a free name beside it:
/// LPM never applied a policy from it, and whatever its maker put there
/// stays theirs to look at.
#[cfg(all(windows, any(test, not(debug_assertions))))]
fn set_aside_windows_policy_entry(policy: &Path, entry: &Path) -> Result<(), LpmError> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut name = entry.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".untrusted-{stamp}"));
    let aside = entry.with_file_name(name);
    tracing::warn!(
        "moving {} to {}: no administrator made it, and LPM never applied a policy from it",
        entry.display(),
        aside.display()
    );
    std::fs::rename(entry, &aside).map_err(|err| {
        let held = matches!(err.raw_os_error(), Some(5 | 32));
        LpmError::Config(format!(
            "could not move {} aside for managed security policy {}{}: {err}",
            entry.display(),
            policy.display(),
            if held {
                " (another program may have it open; close it and try again)"
            } else {
                ""
            }
        ))
    })?;
    WINDOWS_POLICY_SET_ASIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(aside.display().to_string());
    Ok(())
}

/// What this process moved aside (see [`set_aside_windows_policy_entry`]),
/// for the elevated helper to report to the caller whose console stays open.
#[cfg(windows)]
static WINDOWS_POLICY_SET_ASIDE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(windows)]
fn take_windows_policy_set_aside() -> Vec<String> {
    std::mem::take(
        &mut *WINDOWS_POLICY_SET_ASIDE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// The file in the policy directory where the elevated helper records what
/// it moved aside, for its caller to say: its own console closes when it
/// exits. Only administrators can write in that directory and anyone can
/// read it, so the record needs no file of the caller's, which whoever
/// started the helper could name, and no look in `C:\ProgramData`, where any
/// user can make a look-alike of something moved aside.
#[cfg(all(windows, any(test, not(debug_assertions))))]
const WINDOWS_POLICY_SET_ASIDE_RECORD: &str = "set-aside.txt";

/// Records `set_aside` for the run its caller named `run`. Where something
/// was moved aside and no policy directory is left, as when `disable` moved
/// one aside, it makes one in place to hold the record.
#[cfg(all(windows, any(test, not(debug_assertions))))]
fn record_windows_policy_set_aside(
    policy: &Path,
    run: &str,
    set_aside: &[String],
) -> Result<(), LpmError> {
    let Some(directory) = policy.parent() else {
        return Ok(());
    };
    if set_aside.is_empty() {
        return Ok(());
    }
    if windows_policy_entry(directory, true) != WindowsPolicyEntry::Trusted {
        lpm_common::owner_only::create_directory_in_place(
            directory,
            WINDOWS_POLICY_DIRECTORY_SECURITY,
        )
        .map_err(|error| privileged_policy_io_error(policy, "create the directory of", error))?;
    }
    let record = directory.join(WINDOWS_POLICY_SET_ASIDE_RECORD);
    let mut content = format!("{run}\n");
    for aside in set_aside {
        content.push_str(aside);
        content.push('\n');
    }
    lpm_common::write_file_atomic_with_options(
        &record,
        content,
        lpm_common::AtomicWriteOptions::new().sync_file(),
    )
    .map_err(|err| privileged_policy_io_error(&record, "write", err))?;
    give_windows_policy_to_administrators(&record)
}

/// What the helper started for `run` recorded moving aside (see
/// [`record_windows_policy_set_aside`]). The record and its directory must
/// pass the checks LPM makes before it applies a policy, which no one but an
/// administrator can make a file pass.
#[cfg(all(windows, any(test, not(debug_assertions))))]
fn read_windows_policy_set_aside_record(policy: &Path, run: &str) -> Vec<String> {
    let Some(directory) = policy.parent() else {
        return Vec::new();
    };
    let record = directory.join(WINDOWS_POLICY_SET_ASIDE_RECORD);
    if validate_windows_admin_owned_path(directory, true).is_err()
        || validate_windows_admin_owned_path(&record, false).is_err()
    {
        return Vec::new();
    }
    let Ok(text) =
        lpm_common::read_text_file_capped(&record, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return Vec::new();
    };
    let mut lines = text.lines();
    if lines.next() != Some(run) {
        return Vec::new();
    }
    lines.map(str::to_string).collect()
}

/// Adds to `error` what was moved aside before it happened, keeping its
/// code; an error that can't carry it, such as a declined elevation prompt,
/// is warned about instead.
#[cfg(windows)]
fn with_set_aside(error: LpmError, set_aside: &[String]) -> LpmError {
    if set_aside.is_empty() {
        return error;
    }
    let (error, unreported) = error.with_note(format!(
        "before that, LPM moved aside what it never applied: {}",
        set_aside.join(", ")
    ));
    if let Some(note) = unreported {
        lpm_cli_ui::output::warn(&note);
    }
    error
}

/// Makes the Administrators the owner of the policy just written, which the
/// system may have given an administrator's own account instead.
#[cfg(all(windows, any(test, not(debug_assertions))))]
fn give_windows_policy_to_administrators(path: &Path) -> Result<(), LpmError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_OWNER,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_OWNER)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|err| privileged_policy_io_error(path, "open", err))?;
    lpm_common::owner_only::give_to_administrators(&file)
        .map_err(|err| privileged_policy_io_error(path, "give the Administrators", err))
}

/// Where the privileged helper is about to change the policy, makes sure
/// what is there is the administrators' (see
/// [`reclaim_windows_policy_location`]).
#[cfg_attr(
    not(all(windows, not(any(debug_assertions, test)))),
    expect(
        clippy::unnecessary_wraps,
        reason = "only release builds on Windows reclaim the policy location"
    )
)]
fn prepare_policy_location(path: &Path) -> Result<(), LpmError> {
    #[cfg(all(windows, not(any(debug_assertions, test))))]
    if !crate::test_overrides_enabled() {
        reclaim_windows_policy_location(path, false)?;
    }
    #[cfg(not(all(windows, not(any(debug_assertions, test)))))]
    let _ = path;
    Ok(())
}

/// Adds how to get rid of a managed policy that fails its ownership checks
/// on Windows, where any user can create one.
fn with_policy_recovery_hint(error: LpmError) -> LpmError {
    if cfg!(windows) {
        with_policy_recovery_hint_text(error)
    } else {
        error
    }
}

/// A policy that fails its checks, with how an administrator removes it.
/// Other failures, such as the policy path being unreadable, keep their
/// message.
fn with_policy_recovery_hint_text(error: LpmError) -> LpmError {
    match error {
        LpmError::Config(message) => LpmError::Config(format!(
            "{message}. If no administrator set this policy, an administrator can remove it with `lpm security protect disable`"
        )),
        other => other,
    }
}

fn read_managed_policy_value(path: &Path) -> Result<toml::Value, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(toml::Value::Table(toml::map::Map::new()));
        }
        Err(error) => return Err(privileged_policy_io_error(path, "inspect", error)),
    }
    validate_managed_policy_authority(path)?;
    let content = lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|error| managed_policy_error(path, error.to_string()))?;
    toml::from_str(&content).map_err(|e| managed_policy_error(path, format!("parse error: {e}")))
}

fn table_mut<'a>(
    value: &'a mut toml::Value,
    path: &Path,
    label: &str,
) -> Result<&'a mut toml::map::Map<String, toml::Value>, LpmError> {
    value
        .as_table_mut()
        .ok_or_else(|| managed_policy_error(path, format!("must set `{label}` to a TOML table")))
}

fn child_table_mut<'a>(
    table: &'a mut toml::map::Map<String, toml::Value>,
    key: &str,
    path: &Path,
) -> Result<&'a mut toml::map::Map<String, toml::Value>, LpmError> {
    table
        .entry(key.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| managed_policy_error(path, format!("must set `[{key}]` to a TOML table")))
}

fn ensure_protect_policy_metadata(
    table: &mut toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<bool, LpmError> {
    let policy = child_table_mut(table, "policy", path)?;
    let mut changed = false;
    if !policy.contains_key("name") {
        policy.insert(
            "name".to_string(),
            toml::Value::String("lpm local protection".to_string()),
        );
        changed = true;
    }
    if !policy.contains_key("source") {
        policy.insert(
            "source".to_string(),
            toml::Value::String("lpm security protect".to_string()),
        );
        changed = true;
    }
    Ok(changed)
}

fn policy_value_has_enforced_controls(value: &toml::Value) -> bool {
    let Some(table) = value.as_table() else {
        return false;
    };
    table.contains_key(lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
        || table.contains_key(lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY)
        || table.contains_key(lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY)
        || table.contains_key(lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY)
        || table.contains_key(lpm_common::PACKAGE_IMPORT_METHOD_KEY)
        || table.contains_key(MIN_LPM_VERSION_POLICY_KEY)
        || table.contains_key(lpm_common::key_storage::ALLOW_FILE_KEY_STORAGE_POLICY_KEY)
        || table.contains_key(lpm_common::key_storage::TRUST_COMMITTED_APPROVALS_POLICY_KEY)
        || table.contains_key("script-policy")
        || table.contains_key("minimum-release-age-secs")
        || table.contains_key(lpm_cli_config::release_age_config::GLOBAL_EXCLUDE_KEY)
        || table.contains_key(
            lpm_cli_config::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY,
        )
        || table.contains_key(lpm_cli_config::release_age_config::GLOBAL_POLICY_KEY)
        || table.contains_key(lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY)
        || table
            .get("typosquat")
            .and_then(toml::Value::as_table)
            .is_some_and(|typosquat| typosquat.contains_key("allow"))
        || table
            .get("sandbox")
            .and_then(toml::Value::as_table)
            .is_some_and(|sandbox| {
                sandbox.contains_key("mode") || sandbox.contains_key("allow-degraded")
            })
        || table
            .get("sigstore")
            .and_then(toml::Value::as_table)
            .is_some_and(|sigstore| sigstore.contains_key("verify"))
        || table
            .get("socket")
            .and_then(toml::Value::as_table)
            .is_some_and(|socket| socket.contains_key("firewall"))
        || table
            .get(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION)
            .and_then(toml::Value::as_table)
            .is_some_and(|firewall| {
                firewall.contains_key(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_MODE_KEY)
                    || firewall.contains_key("bypass")
                    || firewall.contains_key("bypass-malware")
                    || firewall
                        .get(lpm_cli_config::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION)
                        .and_then(toml::Value::as_table)
                        .is_some_and(|npm| {
                            npm.contains_key(
                                lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION,
                            )
                        })
            })
}

fn remove_empty_table(table: &mut toml::map::Map<String, toml::Value>, key: &str) {
    if table
        .get(key)
        .and_then(toml::Value::as_table)
        .is_some_and(toml::map::Map::is_empty)
    {
        table.remove(key);
    }
}

fn write_managed_policy_value(path: &Path, value: &toml::Value) -> Result<(), LpmError> {
    if path.exists() {
        validate_managed_policy_authority(path)?;
    } else {
        ensure_policy_parent_for_write(path)?;
    }
    let content = toml::to_string_pretty(value)
        .map_err(|e| managed_policy_error(path, format!("serialize error: {e}")))?;
    lpm_common::write_file_atomic_with_options(
        path,
        content,
        lpm_common::AtomicWriteOptions::new()
            .unix_mode(0o644)
            .sync_file(),
    )
    .map_err(|err| privileged_policy_io_error(path, "write", err))?;
    #[cfg(all(windows, not(any(debug_assertions, test))))]
    if !crate::test_overrides_enabled() {
        give_windows_policy_to_administrators(path)?;
    }
    validate_managed_policy_authority(path)
}

/// The firewall modes a managed policy can protect: `off` would not protect
/// against an `LPM_HOME` bypass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedFirewallMode {
    Monitor,
    Enforce,
}

impl ProtectedFirewallMode {
    const fn firewall_mode(self) -> lpm_cli_config::npm_firewall_config::NpmFirewallMode {
        match self {
            Self::Monitor => lpm_cli_config::npm_firewall_config::NpmFirewallMode::Monitor,
            Self::Enforce => lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce,
        }
    }
}

pub fn install_managed_firewall_protection(
    mode: ProtectedFirewallMode,
) -> Result<ManagedProtectionReport, LpmError> {
    let mode = mode.firewall_mode();
    let path = managed_policy_path();
    prepare_policy_location(&path)?;
    let mut value = read_managed_policy_value(&path)?;
    let top = table_mut(&mut value, &path, "policy")?;
    let metadata_changed = ensure_protect_policy_metadata(top, &path)?;
    let firewall = child_table_mut(
        top,
        lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION,
        &path,
    )?;
    let previous_mode = firewall
        .get(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_MODE_KEY)
        .and_then(toml::Value::as_str)
        .and_then(lpm_cli_config::npm_firewall_config::NpmFirewallMode::parse);
    firewall.insert(
        lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_MODE_KEY.to_string(),
        toml::Value::String(mode.as_str().to_string()),
    );
    let changed = metadata_changed || previous_mode != Some(mode);
    if changed {
        write_managed_policy_value(&path, &value)?;
    }
    Ok(ManagedProtectionReport {
        change: if changed {
            ManagedProtectionChange::Enabled
        } else {
            ManagedProtectionChange::Unchanged
        },
        status: load_managed_protection_status()?,
        set_aside: Vec::new(),
    })
}

pub fn remove_managed_firewall_protection() -> Result<ManagedProtectionReport, LpmError> {
    let path = managed_policy_path();
    prepare_policy_location(&path)?;
    if !path.exists() {
        return Ok(ManagedProtectionReport {
            change: ManagedProtectionChange::Unchanged,
            status: managed_protection_status(&path, None),
            set_aside: Vec::new(),
        });
    }
    let mut value = read_managed_policy_value(&path)?;
    let Some(top) = value.as_table_mut() else {
        return Err(managed_policy_error(
            &path,
            "must be a TOML table at the top level",
        ));
    };
    if lpm_cli_config::npm_firewall_config::firewall_policy_table(top)
        .map_err(|message| managed_policy_error(&path, format!("is invalid: {message}")))?
        .is_some()
    {
        return Err(managed_policy_error(
            &path,
            "sets `[firewall.npm.policies]`, which needs `[firewall].mode`; remove that table from the policy before turning managed firewall protection off",
        ));
    }
    let removed = top
        .get_mut(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION)
        .and_then(toml::Value::as_table_mut)
        .and_then(|firewall| {
            firewall.remove(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_MODE_KEY)
        })
        .is_some();
    if !removed {
        return Ok(ManagedProtectionReport {
            change: ManagedProtectionChange::Unchanged,
            status: load_managed_protection_status()?,
            set_aside: Vec::new(),
        });
    }
    remove_empty_table(
        top,
        lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION,
    );
    if policy_value_has_enforced_controls(&value) {
        write_managed_policy_value(&path, &value)?;
    } else {
        validate_managed_policy_authority(&path)?;
        std::fs::remove_file(&path)
            .map_err(|err| privileged_policy_io_error(&path, "remove", err))?;
    }
    Ok(ManagedProtectionReport {
        change: ManagedProtectionChange::Disabled,
        status: load_managed_protection_status()?,
        set_aside: Vec::new(),
    })
}

fn apply_managed_protection_action(
    action: ManagedProtectionAction,
) -> Result<ManagedProtectionReport, LpmError> {
    match action {
        ManagedProtectionAction::EnableMonitor => {
            install_managed_firewall_protection(ProtectedFirewallMode::Monitor)
        }
        ManagedProtectionAction::EnableEnforce => {
            install_managed_firewall_protection(ProtectedFirewallMode::Enforce)
        }
        ManagedProtectionAction::Disable => remove_managed_firewall_protection(),
    }
}

/// The privileged helper. On Windows, given the caller's `run`, it records
/// what it moved aside, whether or not the change succeeded (see
/// `record_windows_policy_set_aside`). The record is a courtesy: a change
/// made stays made, and reported as such, if it can't be written.
pub fn run_internal_managed_protection(
    action: ManagedProtectionAction,
    run: Option<&str>,
) -> Result<(), LpmError> {
    crate::privilege::require_effective_root("security-policy")?;
    let applied = apply_managed_protection_action(action).map(drop);
    #[cfg(all(windows, any(test, not(debug_assertions))))]
    if let Some(run) = run
        && let Err(error) = record_windows_policy_set_aside(
            &managed_policy_path(),
            run,
            &take_windows_policy_set_aside(),
        )
    {
        tracing::warn!("{error}");
    }
    #[cfg(not(all(windows, any(test, not(debug_assertions)))))]
    let _ = run;
    applied
}

pub fn apply_managed_protection_with_privilege(
    action: ManagedProtectionAction,
) -> Result<ManagedProtectionReport, LpmError> {
    #[cfg(debug_assertions)]
    if managed_policy_path_override().is_some() {
        return apply_managed_protection_action(action);
    }

    #[cfg(any(unix, windows))]
    {
        #[cfg(unix)]
        if crate::privilege::is_effective_root() {
            return apply_managed_protection_action(action);
        }
        #[cfg(windows)]
        if crate::privilege::is_elevated() {
            let applied = apply_managed_protection_action(action);
            let set_aside = take_windows_policy_set_aside();
            return match applied {
                Ok(report) => Ok(ManagedProtectionReport {
                    set_aside,
                    ..report
                }),
                Err(error) => Err(with_set_aside(error, &set_aside)),
            };
        }

        // On Windows, a policy that can't be loaded, such as one a
        // non-administrator made, must not keep an administrator from
        // replacing or removing it; elsewhere root can't repair it either.
        #[cfg(windows)]
        let before = load_managed_protection_status().ok();
        #[cfg(not(windows))]
        let before = Some(load_managed_protection_status()?);
        // The helper records what it moves aside under this run's name
        // (release builds only reclaim the policy's place).
        #[cfg(all(windows, any(test, not(debug_assertions))))]
        let run = format!(
            "{:x}-{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            std::process::id()
        );
        #[cfg(all(windows, any(test, not(debug_assertions))))]
        let args = [
            "internal-security-policy".to_string(),
            action.as_str().to_string(),
            "--run".to_string(),
            run.clone(),
        ];
        #[cfg(not(all(windows, any(test, not(debug_assertions)))))]
        let args = [
            "internal-security-policy".to_string(),
            action.as_str().to_string(),
        ];
        let helped = crate::elevation::run_current_exe_helper(
            &args,
            "Password for LPM security-policy update: ",
            "security-policy",
        )
        .map_err(|error| error.into_error(LpmError::Config));
        #[cfg(all(windows, any(test, not(debug_assertions))))]
        let set_aside = read_windows_policy_set_aside_record(&managed_policy_path(), &run);
        #[cfg(all(windows, debug_assertions, not(test)))]
        let set_aside = Vec::new();
        #[cfg(windows)]
        let helped = helped.map_err(|error| with_set_aside(error, &set_aside));
        #[cfg(not(windows))]
        let set_aside = Vec::new();
        helped?;

        let after = load_managed_protection_status()?;
        let change = if before.as_ref() == Some(&after) {
            ManagedProtectionChange::Unchanged
        } else {
            match action {
                ManagedProtectionAction::EnableMonitor | ManagedProtectionAction::EnableEnforce => {
                    ManagedProtectionChange::Enabled
                }
                ManagedProtectionAction::Disable => ManagedProtectionChange::Disabled,
            }
        };
        Ok(ManagedProtectionReport {
            change,
            status: after,
            set_aside,
        })
    }

    #[cfg(not(any(unix, windows)))]
    apply_managed_protection_action(action)
}

#[cfg(all(unix, not(any(debug_assertions, test))))]
fn validate_root_owned_path(path: &Path, expect_dir: bool) -> Result<(), LpmError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| privileged_policy_io_error(path, "inspect", err))?;
    if metadata.file_type().is_symlink() {
        return Err(managed_policy_error(
            path,
            "must not be a symlink-backed path",
        ));
    }
    if expect_dir && !metadata.is_dir() {
        return Err(managed_policy_error(path, "must be a directory"));
    }
    if !expect_dir && !metadata.is_file() {
        return Err(managed_policy_error(path, "must be a regular file"));
    }
    if metadata.uid() != 0 {
        return Err(managed_policy_error(path, "must be owned by root"));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(managed_policy_error(
            path,
            "must not be group- or world-writable",
        ));
    }
    if metadata.file_type().is_socket()
        || metadata.file_type().is_fifo()
        || metadata.file_type().is_block_device()
        || metadata.file_type().is_char_device()
    {
        return Err(managed_policy_error(
            path,
            "must not be a special device path",
        ));
    }
    Ok(())
}

#[cfg(all(unix, not(any(debug_assertions, test))))]
fn validate_managed_policy_authority(path: &Path) -> Result<(), LpmError> {
    if crate::test_overrides_enabled() {
        return Ok(());
    }
    let default_path = Path::new(DEFAULT_SECURITY_POLICY_PATH);
    let canonical = canonical_policy_path(path, default_path)?;

    validate_root_owned_path(path, false)?;
    let mut current = canonical.parent();
    while let Some(dir) = current {
        validate_root_owned_path(dir, true)?;
        current = dir.parent();
    }
    Ok(())
}

#[cfg(all(windows, any(test, not(debug_assertions))))]
fn validate_windows_admin_owned_path(path: &Path, expect_dir: bool) -> Result<(), LpmError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    struct LocalAlloc(*mut c_void);
    impl Drop for LocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn sid_from_sddl(sddl: &[u16]) -> Result<LocalAlloc, LpmError> {
        let mut sid: PSID = std::ptr::null_mut();
        let ok = unsafe { ConvertStringSidToSidW(sddl.as_ptr(), &mut sid) };
        if ok == 0 || sid.is_null() {
            return Err(LpmError::Internal(
                "failed to initialize Windows managed-policy authority SID".into(),
            ));
        }
        Ok(LocalAlloc(sid.cast()))
    }

    fn sid_matches(sid: PSID, trusted: &[LocalAlloc]) -> bool {
        trusted
            .iter()
            .any(|trusted_sid| unsafe { EqualSid(sid, trusted_sid.0.cast()) != 0 })
    }

    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| privileged_policy_io_error(path, "inspect", err))?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(managed_policy_error(
            path,
            "must not be a reparse-point-backed path",
        ));
    }
    if expect_dir && !metadata.is_dir() {
        return Err(managed_policy_error(path, "must be a directory"));
    }
    if !expect_dir && !metadata.is_file() {
        return Err(managed_policy_error(path, "must be a regular file"));
    }

    let system_sid = sid_from_sddl(&[
        b'S' as u16,
        b'-' as u16,
        b'1' as u16,
        b'-' as u16,
        b'5' as u16,
        b'-' as u16,
        b'1' as u16,
        b'8' as u16,
        0,
    ])?;
    let admins_sid = sid_from_sddl(&[
        b'S' as u16,
        b'-' as u16,
        b'1' as u16,
        b'-' as u16,
        b'5' as u16,
        b'-' as u16,
        b'3' as u16,
        b'2' as u16,
        b'-' as u16,
        b'5' as u16,
        b'4' as u16,
        b'4' as u16,
        0,
    ])?;
    let trusted_sids = [system_sid, admins_sid];

    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let path_wide = wide_null(path);
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(managed_policy_error(
            path,
            format!("could not read Windows security descriptor: error {status}"),
        ));
    }
    let _descriptor_guard = LocalAlloc(descriptor.cast());

    if owner.is_null() || !sid_matches(owner, &trusted_sids) {
        return Err(managed_policy_error(
            path,
            "must be owned by SYSTEM or Administrators",
        ));
    }

    let mut owner_from_descriptor: PSID = std::ptr::null_mut();
    let mut owner_defaulted = 0;
    if unsafe {
        GetSecurityDescriptorOwner(descriptor, &mut owner_from_descriptor, &mut owner_defaulted)
    } == 0
        || owner_from_descriptor.is_null()
        || !sid_matches(owner_from_descriptor, &trusted_sids)
    {
        return Err(managed_policy_error(
            path,
            "must have a valid SYSTEM or Administrators owner",
        ));
    }

    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl = std::ptr::null_mut();
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    } == 0
    {
        return Err(managed_policy_error(path, "must have a readable DACL"));
    }
    if dacl_present == 0 || dacl.is_null() {
        return Err(managed_policy_error(path, "must not have a null DACL"));
    }

    let ace_count = unsafe { (*dacl).AceCount };
    for index in 0..ace_count {
        let mut ace: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, u32::from(index), &mut ace) } == 0 || ace.is_null() {
            return Err(managed_policy_error(path, "has an unreadable DACL entry"));
        }
        let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
        // Conditional, object and compound entries can grant access too
        // (NTFS honours `(XA;…;(Member_of …))`), so only plain allow and
        // deny entries are accepted.
        match u32::from(header.AceType) {
            ACCESS_ALLOWED_ACE_TYPE => {}
            ACCESS_DENIED_ACE_TYPE => continue,
            _ => {
                return Err(managed_policy_error(
                    path,
                    "must not have conditional, object or other special access entries",
                ));
            }
        }
        let allowed = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
        if !windows_policy_access_can_modify(allowed.Mask) {
            continue;
        }
        let sid = std::ptr::addr_of!(allowed.SidStart).cast::<c_void>() as PSID;
        if !sid_matches(sid, &trusted_sids) {
            return Err(managed_policy_error(
                path,
                "must not grant write access to non-administrator principals",
            ));
        }
    }

    Ok(())
}

#[cfg(all(windows, not(any(debug_assertions, test))))]
fn validate_managed_policy_authority(path: &Path) -> Result<(), LpmError> {
    if crate::test_overrides_enabled() {
        return Ok(());
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|err| privileged_policy_io_error(path, "resolve", err))?;
    let default_path = PathBuf::from(DEFAULT_SECURITY_POLICY_PATH);
    let canonical_default = std::fs::canonicalize(&default_path)
        .map_err(|err| privileged_policy_io_error(&default_path, "resolve", err))?;
    if !canonical
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(canonical_default.as_os_str().to_string_lossy().as_ref())
    {
        return Err(managed_policy_error(
            path,
            format!("must resolve to {}", DEFAULT_SECURITY_POLICY_PATH),
        ));
    }

    validate_windows_admin_owned_path(path, false)?;
    let Some(parent) = path.parent() else {
        return Err(managed_policy_error(
            path,
            "must have a managed parent directory",
        ));
    };
    validate_windows_admin_owned_path(parent, true)?;
    Ok(())
}

#[cfg(any(debug_assertions, test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "debug/test stub must preserve the fallible production signature"
)]
fn validate_managed_policy_authority(_path: &Path) -> Result<(), LpmError> {
    Ok(())
}

fn parse_policy_u64(path: &Path, key: &str, value: &toml::Value) -> Result<Option<u64>, LpmError> {
    match value {
        toml::Value::Integer(raw) => u64::try_from(*raw)
            .map(Some)
            .map_err(|_| managed_policy_error(path, format!("has invalid `{key}` value `{raw}`"))),
        toml::Value::String(raw) => {
            lpm_cli_config::release_age_config::parse_strict_u64_string(raw)
                .map(Some)
                .ok_or_else(|| {
                    managed_policy_error(path, format!("has invalid `{key}` value `{raw}`"))
                })
        }
        _ => Err(managed_policy_error(
            path,
            format!("must set `{key}` to a non-negative integer second count"),
        )),
    }
}

fn parse_policy_sigstore(path: &Path, raw: &str) -> Result<EnforceMode, LpmError> {
    match raw {
        "deny" => Ok(EnforceMode::Deny),
        "warn" => Ok(EnforceMode::Warn),
        "off" => Ok(EnforceMode::Off),
        _ => Err(managed_policy_error(
            path,
            format!("has invalid `[sigstore].verify` value `{raw}`"),
        )),
    }
}

fn parse_policy_firewall(
    path: &Path,
    raw: &str,
) -> Result<lpm_cli_config::npm_firewall_config::NpmFirewallMode, LpmError> {
    lpm_cli_config::npm_firewall_config::NpmFirewallMode::parse(raw).ok_or_else(|| {
        managed_policy_error(path, format!("has invalid `[firewall].mode` value `{raw}`"))
    })
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnixPathAuthorityStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
    mode: u32,
    uid: u32,
}

#[cfg(unix)]
impl UnixPathAuthorityStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mode: meta.mode(),
            uid: meta.uid(),
        }
    }

    /// For real ancestor directories, track identity and ownership/mode bits
    /// (`dev`, `ino`, `mode`, `uid`) so unrelated sibling entries written in
    /// `/etc` or `$TMPDIR` do not spuriously invalidate the stamp while `chmod`,
    /// `chown`, or directory replacement still invalidate immediately.
    fn from_ancestor_metadata(meta: &std::fs::Metadata) -> Self {
        if meta.file_type().is_dir() {
            use std::os::unix::fs::MetadataExt;

            Self {
                len: 0,
                modified: None,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: 0,
                ctime_nsec: 0,
                mode: meta.mode(),
                uid: meta.uid(),
            }
        } else {
            Self::from_metadata(meta)
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ManagedPolicyStamp {
    file: UnixPathAuthorityStamp,
    saw_symlink: bool,
    canonical_path: PathBuf,
    canonical_file: Option<UnixPathAuthorityStamp>,
    /// Stamps for every lexical ancestor directory from the policy parent up to `/`.
    lexical_ancestors: Vec<UnixPathAuthorityStamp>,
    /// Stamps for every canonical ancestor directory validated by
    /// `validate_managed_policy_authority` (for example `/private/etc` and
    /// `/private` behind `/etc` on macOS).
    canonical_ancestors: Vec<UnixPathAuthorityStamp>,
}

#[cfg(unix)]
impl ManagedPolicyStamp {
    fn is_clean_absolute(path: &Path) -> bool {
        path.is_absolute()
            && !path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
    }

    fn capture(path: &Path) -> Result<Option<Self>, std::io::Error> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let file = UnixPathAuthorityStamp::from_metadata(&meta);
        let file_is_symlink = meta.file_type().is_symlink();
        let mut saw_symlink = file_is_symlink || !Self::is_clean_absolute(path);
        let mut lexical_ancestors = Vec::new();
        let mut current = path.parent();
        while let Some(dir) = current {
            if dir.as_os_str().is_empty() {
                break;
            }
            let dir_meta = std::fs::symlink_metadata(dir)?;
            if dir_meta.file_type().is_symlink() {
                saw_symlink = true;
            }
            lexical_ancestors.push(UnixPathAuthorityStamp::from_ancestor_metadata(&dir_meta));
            current = dir.parent();
        }
        let (canonical_path, canonical_file, canonical_ancestors) = if !saw_symlink {
            (path.to_path_buf(), None, lexical_ancestors.clone())
        } else {
            let canonical_path = std::fs::canonicalize(path)?;
            let canonical_file = file_is_symlink
                .then(|| {
                    std::fs::symlink_metadata(&canonical_path)
                        .map(|m| UnixPathAuthorityStamp::from_metadata(&m))
                })
                .transpose()?;
            let mut canonical_ancestors = Vec::new();
            let mut canonical_current = canonical_path.parent();
            while let Some(dir) = canonical_current {
                if dir.as_os_str().is_empty() {
                    break;
                }
                let dir_meta = std::fs::symlink_metadata(dir)?;
                canonical_ancestors.push(UnixPathAuthorityStamp::from_ancestor_metadata(&dir_meta));
                canonical_current = dir.parent();
            }
            (canonical_path, canonical_file, canonical_ancestors)
        };
        Ok(Some(Self {
            file,
            saw_symlink,
            canonical_path,
            canonical_file,
            lexical_ancestors,
            canonical_ancestors,
        }))
    }

    /// Re-verifies a previously captured stamp. Direct non-symlink paths skip
    /// `canonicalize(2)` entirely; paths that traversed a symlink fall back to
    /// `canonicalize(2)` so multi-hop symlink retargeting is always caught.
    fn matches_live(&self, path: &Path) -> Result<Option<bool>, std::io::Error> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if UnixPathAuthorityStamp::from_metadata(&meta) != self.file {
            return Ok(Some(false));
        }
        let mut idx = 0usize;
        let mut current = path.parent();
        while let Some(dir) = current {
            if dir.as_os_str().is_empty() {
                break;
            }
            let dir_meta = std::fs::symlink_metadata(dir)?;
            if self.lexical_ancestors.get(idx)
                != Some(&UnixPathAuthorityStamp::from_ancestor_metadata(&dir_meta))
            {
                return Ok(Some(false));
            }
            idx += 1;
            current = dir.parent();
        }
        if idx != self.lexical_ancestors.len() {
            return Ok(Some(false));
        }
        if !self.saw_symlink {
            return Ok(Some(true));
        }
        // `symlink_metadata(path)` already succeeded above, so `NotFound` when
        // resolving or re-stating the canonical target means a dangling symlink
        // or concurrent replacement — force the serialized cache-miss path so
        // `load_managed_policy()` fails closed instead of treating it as absent.
        let live_canonical = match std::fs::canonicalize(path) {
            Ok(resolved) => resolved,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Some(false)),
            Err(error) => return Err(error),
        };
        if live_canonical != self.canonical_path {
            return Ok(Some(false));
        }
        if let Some(expected_canonical_file) = self.canonical_file {
            let canonical_meta = match std::fs::symlink_metadata(&live_canonical) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Some(false));
                }
                Err(error) => return Err(error),
            };
            if UnixPathAuthorityStamp::from_metadata(&canonical_meta) != expected_canonical_file {
                return Ok(Some(false));
            }
        }
        let mut canonical_idx = 0usize;
        let mut canonical_current = live_canonical.parent();
        while let Some(dir) = canonical_current {
            if dir.as_os_str().is_empty() {
                break;
            }
            let dir_meta = std::fs::symlink_metadata(dir)?;
            if self.canonical_ancestors.get(canonical_idx)
                != Some(&UnixPathAuthorityStamp::from_ancestor_metadata(&dir_meta))
            {
                return Ok(Some(false));
            }
            canonical_idx += 1;
            canonical_current = dir.parent();
        }
        Ok(Some(canonical_idx == self.canonical_ancestors.len()))
    }
}

#[derive(Default)]
pub struct ManagedPolicyCache {
    #[cfg(unix)]
    entries:
        std::sync::Mutex<std::collections::HashMap<PathBuf, (ManagedPolicyStamp, ManagedPolicy)>>,
    #[cfg(unix)]
    load_lock: std::sync::Mutex<()>,
}

tokio::task_local! {
    static SCOPED_MANAGED_POLICY_CACHE: std::sync::Arc<ManagedPolicyCache>;
}

pub fn new_managed_policy_cache() -> std::sync::Arc<ManagedPolicyCache> {
    std::sync::Arc::new(ManagedPolicyCache::default())
}

pub fn current_or_new_managed_policy_cache() -> std::sync::Arc<ManagedPolicyCache> {
    SCOPED_MANAGED_POLICY_CACHE
        .try_with(std::sync::Arc::clone)
        .unwrap_or_else(|_| new_managed_policy_cache())
}

pub async fn scope_managed_policy_cache<F>(
    cache: std::sync::Arc<ManagedPolicyCache>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    SCOPED_MANAGED_POLICY_CACHE.scope(cache, future).await
}

pub(super) fn load_managed_policy() -> Result<Option<ManagedPolicy>, LpmError> {
    let path = managed_policy_path();
    #[cfg(not(unix))]
    {
        load_managed_policy_from_disk(path)
    }
    #[cfg(unix)]
    {
        let Ok(cache) = SCOPED_MANAGED_POLICY_CACHE.try_with(std::sync::Arc::clone) else {
            return load_managed_policy_from_disk(path);
        };

        // Always inspect the policy file and every ancestor directory via
        // `symlink_metadata` so newly-created, replaced, or chmod/chown'd
        // policy files or parents are never shadowed by a stale cache entry.
        let cached_entry = cache
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&path)
            .cloned();
        if let Some((cached_stamp, cached_policy)) = cached_entry {
            match cached_stamp
                .matches_live(&path)
                .map_err(|error| privileged_policy_io_error(&path, "inspect", error))?
            {
                None => {
                    cache
                        .entries
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&path);
                    return Ok(None);
                }
                Some(true) => return Ok(Some(cached_policy)),
                Some(false) => {}
            }
        } else {
            match std::fs::symlink_metadata(&path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(privileged_policy_io_error(&path, "inspect", error)),
            }
        }

        // Serialize cache-miss disk reads so concurrent workers share a single
        // parse and cannot publish an older policy generation over a newer one.
        let _loading = cache
            .load_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(pre_stamp) = ManagedPolicyStamp::capture(&path)
            .map_err(|error| privileged_policy_io_error(&path, "inspect", error))?
        else {
            cache
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&path);
            return Ok(None);
        };
        if let Some((cached_stamp, cached_policy)) = cache
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&path)
            && *cached_stamp == pre_stamp
        {
            return Ok(Some(cached_policy.clone()));
        }

        let policy = load_managed_policy_from_disk(path.clone())?;
        let post_stamp = ManagedPolicyStamp::capture(&path).ok().flatten();
        match (policy.as_ref(), post_stamp) {
            (Some(parsed), Some(stamp)) if stamp == pre_stamp => {
                cache
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(path, (stamp, parsed.clone()));
            }
            _ => {
                cache
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&path);
            }
        }
        Ok(policy)
    }
}

fn load_managed_policy_from_disk(path: PathBuf) -> Result<Option<ManagedPolicy>, LpmError> {
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(privileged_policy_io_error(&path, "inspect", error)),
    }
    validate_managed_policy_authority(&path).map_err(with_policy_recovery_hint)?;

    let content = lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|error| managed_policy_error(&path, error.to_string()))?;
    let parsed: toml::Value = toml::from_str(&content)
        .map_err(|e| managed_policy_error(&path, format!("parse error: {e}")))?;
    let table = parsed
        .as_table()
        .ok_or_else(|| managed_policy_error(&path, "must be a TOML table at the top level"))?;

    let policy_meta = table.get("policy").and_then(|value| value.as_table());
    let name = policy_meta
        .and_then(|meta| meta.get("name"))
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let source = policy_meta
        .and_then(|meta| meta.get("source"))
        .and_then(|value| value.as_str())
        .map(str::to_string);

    let script_policy = table
        .get("script-policy")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| managed_policy_error(&path, "must set `script-policy` to a string"))
        })
        .transpose()?
        .map(|raw| ScriptPolicy::parse(raw).map_err(|e| managed_policy_error(&path, e.to_string())))
        .transpose()?;

    let minimum_release_age_secs = table
        .get("minimum-release-age-secs")
        .map(|value| parse_policy_u64(&path, "minimum-release-age-secs", value))
        .transpose()?
        .flatten();
    let minimum_release_age_exclude = parse_managed_release_age_exclude(&path, table)?;
    let minimum_release_age_allow_unverifiable_registries =
        parse_managed_release_age_allow_unverifiable_registries(&path, table)?;

    let release_age_policy = table
        .get(lpm_cli_config::release_age_config::GLOBAL_POLICY_KEY)
        .map(|value| {
            value.as_str().ok_or_else(|| {
                managed_policy_error(&path, "must set `release-age-policy` to a string")
            })
        })
        .transpose()?
        .map(|raw| {
            ReleaseAgePolicy::parse("release-age-policy", raw)
                .map_err(|e| managed_policy_error(&path, e.to_string()))
        })
        .transpose()?;

    let sandbox = table
        .get("sandbox")
        .map(|value| {
            value
                .as_table()
                .ok_or_else(|| managed_policy_error(&path, "must set `[sandbox]` to a TOML table"))
        })
        .transpose()?;
    let sandbox_mode = sandbox
        .and_then(|tbl| tbl.get("mode"))
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| managed_policy_error(&path, "must set `[sandbox].mode` to a string"))
        })
        .transpose()?
        .map(|raw| {
            ResolvedSandboxMode::parse_for_security_floor(raw).ok_or_else(|| {
                managed_policy_error(&path, format!("has invalid `[sandbox].mode` value `{raw}`"))
            })
        })
        .transpose()?;
    let sandbox_allow_degraded = sandbox
        .and_then(|tbl| tbl.get("allow-degraded"))
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                managed_policy_error(&path, "must set `[sandbox].allow-degraded` to a boolean")
            })
        })
        .transpose()?;

    let sigstore = table
        .get("sigstore")
        .map(|value| {
            value
                .as_table()
                .ok_or_else(|| managed_policy_error(&path, "must set `[sigstore]` to a TOML table"))
        })
        .transpose()?;
    let sigstore_verify = sigstore
        .and_then(|tbl| tbl.get("verify"))
        .map(|value| {
            value.as_str().ok_or_else(|| {
                managed_policy_error(&path, "must set `[sigstore].verify` to a string")
            })
        })
        .transpose()?
        .map(|raw| parse_policy_sigstore(&path, raw))
        .transpose()?;

    let typosquat_guard = table
        .get(lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY)
        .map(|value| {
            value.as_str().ok_or_else(|| {
                managed_policy_error(&path, "must set `typosquat-guard` to a string")
            })
        })
        .transpose()?
        .map(|raw| {
            lpm_cli_config::typosquat_config::TyposquatGuardSelection::parse(raw).ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!("has invalid `typosquat-guard` value `{raw}`"),
                )
            })
        })
        .transpose()?;
    let typosquat_allow = parse_managed_typosquat_allow(&path, table)?;

    let firewall = table
        .get(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION)
        .map(|value| {
            value
                .as_table()
                .ok_or_else(|| managed_policy_error(&path, "must set `[firewall]` to a TOML table"))
        })
        .transpose()?;
    let firewall_mode = firewall
        .and_then(|tbl| tbl.get(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_MODE_KEY))
        .map(|value| {
            value.as_str().ok_or_else(|| {
                managed_policy_error(&path, "must set `[firewall].mode` to a string")
            })
        })
        .transpose()?
        .map(|raw| parse_policy_firewall(&path, raw))
        .transpose()?;
    let firewall_bypass = parse_managed_firewall_bypass(&path, firewall)?;
    let firewall_policies = lpm_cli_config::npm_firewall_config::firewall_policy_table(table)
        .and_then(|policies| {
            policies
                .map(lpm_cli_config::npm_firewall_config::parse_policy_table)
                .transpose()
        })
        .map_err(|message| managed_policy_error(&path, format!("is invalid: {message}")))?;
    if firewall_policies.is_some() && firewall_mode.is_none() {
        return Err(managed_policy_error(
            &path,
            "must set `[firewall].mode` when it sets `[firewall.npm.policies]`; otherwise the firewall the profile governs can be turned off locally",
        ));
    }
    let install_time_source_analysis = table
        .get(lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "must set `{}` to a boolean",
                        lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY
                    ),
                )
            })
        })
        .transpose()?;
    let socket_firewall = table
        .get(lpm_cli_config::socket_config::SOCKET_TABLE)
        .map(|value| {
            value
                .as_table()
                .ok_or_else(|| managed_policy_error(&path, "must set `[socket]` to a TOML table"))
        })
        .transpose()?
        .and_then(|socket| socket.get(lpm_cli_config::socket_config::FIREWALL_KEY))
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                managed_policy_error(&path, "must set `[socket].firewall` to a boolean")
            })
        })
        .transpose()?;
    let trust_policy = table
        .get(lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY)
        .map(|value| {
            let raw = value.as_str().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "must set `{}` to a string",
                        lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY
                    ),
                )
            })?;
            lpm_common::TrustPolicyMode::parse(raw).ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "has invalid `{}` `{raw}`; expected off or no-downgrade",
                        lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY
                    ),
                )
            })
        })
        .transpose()?;
    let trust_policy_ignore_after_secs = table
        .get(lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY)
        .map(|value| match value {
            toml::Value::Integer(n) if *n >= 0 => {
                let secs = *n as u64;
                Ok((secs > 0).then_some(secs))
            }
            toml::Value::String(raw) => {
                lpm_cli_config::trust_policy_config::parse_trust_policy_ignore_after(raw).map_err(
                    |_| {
                        managed_policy_error(
                            &path,
                            format!(
                                "has invalid `{}` `{raw}`",
                                lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY
                            ),
                        )
                    },
                )
            }
            _ => Err(managed_policy_error(
                &path,
                format!(
                    "must set `{}` to a non-negative integer or duration string",
                    lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY
                ),
            )),
        })
        .transpose()?;
    let block_exotic_subdeps = table
        .get(lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY)
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "must set `{}` to a boolean",
                        lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY
                    ),
                )
            })
        })
        .transpose()?;
    let package_import_method = table
        .get(lpm_common::PACKAGE_IMPORT_METHOD_KEY)
        .map(|value| {
            let raw = value.as_str().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "must set `{}` to one of: {}",
                        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
                        lpm_common::PACKAGE_IMPORT_METHOD_VALUES.join(" | ")
                    ),
                )
            })?;
            lpm_common::PackageImportMethod::parse(raw).ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "has invalid `{}` value `{raw}`; expected one of: {}",
                        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
                        lpm_common::PACKAGE_IMPORT_METHOD_VALUES.join(" | ")
                    ),
                )
            })
        })
        .transpose()?;
    let min_lpm_version = table
        .get(MIN_LPM_VERSION_POLICY_KEY)
        .map(|value| {
            let raw = value.as_str().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!("must set `{MIN_LPM_VERSION_POLICY_KEY}` to a stable semver string"),
                )
            })?;
            let parsed = lpm_semver::Version::parse(raw.trim()).map_err(|_| {
                managed_policy_error(
                    &path,
                    format!(
                        "has invalid `{MIN_LPM_VERSION_POLICY_KEY}` value `{raw}`: expected exact stable semver (e.g. `0.90.0`)"
                    ),
                )
            })?;
            if !parsed.pre_str().is_empty() || !parsed.build_str().is_empty() {
                return Err(managed_policy_error(
                    &path,
                    format!(
                        "has invalid `{MIN_LPM_VERSION_POLICY_KEY}` value `{raw}`: prerelease or build metadata is not allowed"
                    ),
                ));
            }
            Ok(parsed)
        })
        .transpose()?;
    let allow_file_key_storage = table
        .get(lpm_common::key_storage::ALLOW_FILE_KEY_STORAGE_POLICY_KEY)
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "must set `{}` to a boolean",
                        lpm_common::key_storage::ALLOW_FILE_KEY_STORAGE_POLICY_KEY
                    ),
                )
            })
        })
        .transpose()?;
    let trust_committed_approvals = table
        .get(lpm_common::key_storage::TRUST_COMMITTED_APPROVALS_POLICY_KEY)
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                managed_policy_error(
                    &path,
                    format!(
                        "must set `{}` to a boolean",
                        lpm_common::key_storage::TRUST_COMMITTED_APPROVALS_POLICY_KEY
                    ),
                )
            })
        })
        .transpose()?;

    let mut enforced_controls = Vec::new();
    if script_policy.is_some() {
        enforced_controls.push("script-policy".to_string());
    }
    if minimum_release_age_secs.is_some() {
        enforced_controls.push("minimum-release-age-secs".to_string());
    }
    if !minimum_release_age_exclude.is_empty() {
        enforced_controls.push(lpm_cli_config::release_age_config::GLOBAL_EXCLUDE_KEY.to_string());
    }
    if !minimum_release_age_allow_unverifiable_registries.is_empty() {
        enforced_controls.push(
            lpm_cli_config::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY
                .to_string(),
        );
    }
    if release_age_policy.is_some() {
        enforced_controls.push(lpm_cli_config::release_age_config::GLOBAL_POLICY_KEY.to_string());
    }
    if sandbox_mode.is_some() {
        enforced_controls.push("sandbox.mode".to_string());
    }
    if sandbox_allow_degraded.is_some() {
        enforced_controls.push("sandbox.allow-degraded".to_string());
    }
    if sigstore_verify.is_some() {
        enforced_controls.push("sigstore.verify".to_string());
    }
    if typosquat_guard.is_some() {
        enforced_controls.push(lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY.to_string());
    }
    if !typosquat_allow.is_empty() {
        enforced_controls.push("typosquat.allow".to_string());
    }
    if firewall_mode.is_some() {
        enforced_controls.push("firewall.mode".to_string());
    }
    if firewall_policies.is_some() {
        enforced_controls.push("firewall.npm.policies".to_string());
    }
    if !firewall_bypass.is_empty() {
        enforced_controls.push("firewall.bypass".to_string());
    }
    if install_time_source_analysis.is_some() {
        enforced_controls.push(
            lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY.to_string(),
        );
    }
    if socket_firewall.is_some() {
        enforced_controls.push(lpm_cli_config::socket_config::FIREWALL_SETTING.to_string());
    }
    if trust_policy.is_some() {
        enforced_controls.push(lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY.to_string());
    }
    if trust_policy_ignore_after_secs.is_some() {
        enforced_controls
            .push(lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY.to_string());
    }
    if block_exotic_subdeps.is_some() {
        enforced_controls
            .push(lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY.to_string());
    }
    if package_import_method.is_some() {
        enforced_controls.push(lpm_common::PACKAGE_IMPORT_METHOD_KEY.to_string());
    }
    if min_lpm_version.is_some() {
        enforced_controls.push(MIN_LPM_VERSION_POLICY_KEY.to_string());
    }
    if allow_file_key_storage.is_some() {
        enforced_controls
            .push(lpm_common::key_storage::ALLOW_FILE_KEY_STORAGE_POLICY_KEY.to_string());
    }
    if trust_committed_approvals.is_some() {
        enforced_controls
            .push(lpm_common::key_storage::TRUST_COMMITTED_APPROVALS_POLICY_KEY.to_string());
    }

    let warnings = collect_unknown_managed_policy_warnings(&path, table);

    Ok(Some(ManagedPolicy {
        status: ManagedPolicyStatus {
            path: path.display().to_string(),
            name,
            source,
            enforced_controls,
            warnings,
        },
        script_policy,
        minimum_release_age_secs,
        minimum_release_age_exclude,
        minimum_release_age_allow_unverifiable_registries,
        release_age_policy,
        sandbox_mode,
        sandbox_allow_degraded,
        sigstore_verify,
        typosquat_guard,
        typosquat_allow,
        firewall_mode,
        firewall_policies,
        firewall_bypass,
        install_time_source_analysis,
        socket_firewall,
        trust_policy,
        trust_policy_ignore_after_secs,
        block_exotic_subdeps,
        package_import_method,
        min_lpm_version,
        allow_file_key_storage,
        trust_committed_approvals,
    }))
}

fn parse_managed_release_age_exclude(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<Vec<String>, LpmError> {
    let key = lpm_cli_config::release_age_config::GLOBAL_EXCLUDE_KEY;
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let entries = value.as_array().ok_or_else(|| {
        managed_policy_error(path, format!("must set `{key}` to an array of strings"))
    })?;
    let mut raw_excludes = Vec::with_capacity(entries.len());
    for entry in entries {
        let selector = entry
            .as_str()
            .ok_or_else(|| managed_policy_error(path, format!("must list strings in `{key}`")))?;
        raw_excludes.push(selector.to_string());
    }
    lpm_cli_config::release_age_config::validate_release_age_excludes(key, &raw_excludes)
        .map_err(|err| managed_policy_error(path, err.to_string()))
}

fn parse_managed_release_age_allow_unverifiable_registries(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<Vec<String>, LpmError> {
    let key = lpm_cli_config::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY;
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let entries = value.as_array().ok_or_else(|| {
        managed_policy_error(path, format!("must set `{key}` to an array of strings"))
    })?;
    let mut raw_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        let registry = entry
            .as_str()
            .ok_or_else(|| managed_policy_error(path, format!("must list strings in `{key}`")))?;
        raw_entries.push(registry.to_string());
    }
    lpm_cli_config::release_age_config::validate_allow_unverifiable_registries(key, &raw_entries)
        .map_err(|err| managed_policy_error(path, err.to_string()))
}

fn is_valid_npm_package_component(component: &str) -> bool {
    !component.is_empty()
        && !component.starts_with('.')
        && !component.starts_with('_')
        && !component.starts_with('-')
        && component
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'))
}

fn is_valid_exact_npm_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 || name == "node_modules" || name == "favicon.ico" {
        return false;
    }
    if !matches!(
        lpm_semver::parse_policy_exclusion_selector(name),
        Ok(lpm_semver::PolicyExclusionSelector::Package(_))
    ) {
        return false;
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !pkg.contains('/')
            && is_valid_npm_package_component(scope)
            && is_valid_npm_package_component(pkg)
    } else {
        !name.contains('/') && is_valid_npm_package_component(name)
    }
}

fn parse_managed_typosquat_allow(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<Vec<ManagedTyposquatAllow>, LpmError> {
    let Some(typosquat_val) = table.get("typosquat") else {
        return Ok(Vec::new());
    };
    let typosquat = typosquat_val
        .as_table()
        .ok_or_else(|| managed_policy_error(path, "must set `[typosquat]` to a TOML table"))?;
    let Some(allow_val) = typosquat.get("allow") else {
        return Ok(Vec::new());
    };
    let entries = allow_val.as_array().ok_or_else(|| {
        managed_policy_error(path, "must set `[[typosquat.allow]]` to an array of tables")
    })?;
    let mut allow = Vec::with_capacity(entries.len());
    for entry in entries {
        let entry_table = entry.as_table().ok_or_else(|| {
            managed_policy_error(
                path,
                "each `[[typosquat.allow]]` entry must be a TOML table",
            )
        })?;
        let package = entry_table
            .get("package")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| {
                managed_policy_error(path, "each `[[typosquat.allow]]` entry needs `package`")
            })?;
        if !is_valid_exact_npm_package_name(package) {
            return Err(managed_policy_error(
                path,
                format!(
                    "`[[typosquat.allow]].package` entry `{package}` must be a valid exact npm package name"
                ),
            ));
        }
        let reason = entry_table
            .get("reason")
            .and_then(toml::Value::as_str)
            .unwrap_or_default()
            .trim();
        if reason.is_empty() {
            return Err(managed_policy_error(
                path,
                format!("`[[typosquat.allow]]` entry for `{package}` needs a non-empty `reason`"),
            ));
        }
        if entry_table.get("similar-to").is_some() && entry_table.get("similar_to").is_some() {
            return Err(managed_policy_error(
                path,
                "use only one of `similar-to` or `similar_to` in `[[typosquat.allow]]`",
            ));
        }
        let similar_to = entry_table
            .get("similar-to")
            .or_else(|| entry_table.get("similar_to"))
            .map(|value| {
                value.as_str().map(str::to_string).ok_or_else(|| {
                    managed_policy_error(
                        path,
                        "`[[typosquat.allow]].similar-to` must be a string when present",
                    )
                })
            })
            .transpose()?;
        allow.push(ManagedTyposquatAllow {
            package: package.to_string(),
            similar_to,
            reason: reason.to_string(),
        });
    }
    Ok(allow)
}

const MANAGED_POLICY_UNKNOWN_KEY_CODE: &str = "managed_policy_unknown_key";

const TOP_LEVEL_MANAGED_KEYS: &[&str] = &[
    "policy",
    "script-policy",
    "minimum-release-age-secs",
    "minimum-release-age-exclude",
    "minimum-release-age-allow-unverifiable-registries",
    "release-age-policy",
    "sandbox",
    "sigstore",
    "typosquat-guard",
    "typosquat",
    "firewall",
    "install-time-source-analysis",
    "socket",
    "trust-policy",
    "trust-policy-ignore-after-secs",
    "block-exotic-subdeps",
    "package-import-method",
    "min-lpm-version",
    "allow-file-key-storage",
    "trust-committed-approvals",
];

const POLICY_META_KEYS: &[&str] = &["name", "source"];
const SANDBOX_KEYS: &[&str] = &["mode", "allow-degraded"];
const SIGSTORE_KEYS: &[&str] = &["verify"];
const TYPOSQUAT_SECTION_KEYS: &[&str] = &["allow"];
const TYPOSQUAT_ALLOW_ENTRY_KEYS: &[&str] = &["package", "similar-to", "similar_to", "reason"];
const FIREWALL_KEYS: &[&str] = &["mode", "bypass", "bypass-malware", "npm"];
const FIREWALL_NPM_KEYS: &[&str] = &["policies"];
const SOCKET_KEYS: &[&str] = &["firewall"];

fn collect_unknown_managed_policy_warnings(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
) -> Vec<ManagedPolicyWarning> {
    let mut warnings = Vec::new();
    let path_str = path.display().to_string();

    for key in table.keys() {
        if !TOP_LEVEL_MANAGED_KEYS.contains(&key.as_str()) {
            let suggestion = suggest_managed_policy_key(key, TOP_LEVEL_MANAGED_KEYS, None);
            warnings.push(build_unknown_key_warning(&path_str, key, suggestion));
        }
    }

    if let Some(policy_meta) = table.get("policy").and_then(toml::Value::as_table) {
        collect_unknown_subtable_keys(
            &path_str,
            "policy",
            policy_meta,
            POLICY_META_KEYS,
            &mut warnings,
        );
    }
    if let Some(sandbox) = table.get("sandbox").and_then(toml::Value::as_table) {
        collect_unknown_subtable_keys(&path_str, "sandbox", sandbox, SANDBOX_KEYS, &mut warnings);
    }
    if let Some(sigstore) = table.get("sigstore").and_then(toml::Value::as_table) {
        collect_unknown_subtable_keys(
            &path_str,
            "sigstore",
            sigstore,
            SIGSTORE_KEYS,
            &mut warnings,
        );
    }
    if let Some(typosquat) = table.get("typosquat").and_then(toml::Value::as_table) {
        collect_unknown_subtable_keys(
            &path_str,
            "typosquat",
            typosquat,
            TYPOSQUAT_SECTION_KEYS,
            &mut warnings,
        );
        if let Some(entries) = typosquat.get("allow").and_then(toml::Value::as_array) {
            for entry in entries {
                if let Some(entry_table) = entry.as_table() {
                    collect_unknown_subtable_keys(
                        &path_str,
                        "typosquat.allow",
                        entry_table,
                        TYPOSQUAT_ALLOW_ENTRY_KEYS,
                        &mut warnings,
                    );
                }
            }
        }
    }
    if let Some(firewall) = table.get("firewall").and_then(toml::Value::as_table) {
        collect_unknown_subtable_keys(
            &path_str,
            "firewall",
            firewall,
            FIREWALL_KEYS,
            &mut warnings,
        );
        if let Some(npm) = firewall.get("npm").and_then(toml::Value::as_table) {
            collect_unknown_subtable_keys(
                &path_str,
                "firewall.npm",
                npm,
                FIREWALL_NPM_KEYS,
                &mut warnings,
            );
            if let Some(policies) = npm.get("policies").and_then(toml::Value::as_table) {
                collect_unknown_subtable_keys(
                    &path_str,
                    "firewall.npm.policies",
                    policies,
                    &lpm_cli_config::npm_firewall_config::POLICY_KEYS,
                    &mut warnings,
                );
            }
        }
    }
    if let Some(socket) = table.get("socket").and_then(toml::Value::as_table) {
        collect_unknown_subtable_keys(&path_str, "socket", socket, SOCKET_KEYS, &mut warnings);
    }

    warnings
}

fn collect_unknown_subtable_keys(
    path_str: &str,
    prefix: &str,
    table: &toml::map::Map<String, toml::Value>,
    valid_keys: &[&str],
    warnings: &mut Vec<ManagedPolicyWarning>,
) {
    for key in table.keys() {
        if !valid_keys.contains(&key.as_str()) {
            let full_key = format!("{prefix}.{key}");
            let suggestion = suggest_managed_policy_key(key, valid_keys, Some(prefix));
            warnings.push(build_unknown_key_warning(path_str, &full_key, suggestion));
        }
    }
}

fn build_unknown_key_warning(
    path_str: &str,
    key: &str,
    did_you_mean: Option<String>,
) -> ManagedPolicyWarning {
    let message = match &did_you_mean {
        Some(suggestion) => format!(
            "managed security policy `{path_str}` contains unknown key `{key}` (ignored); did you mean `{suggestion}`?"
        ),
        None => {
            format!("managed security policy `{path_str}` contains unknown key `{key}` (ignored)")
        }
    };
    ManagedPolicyWarning {
        code: MANAGED_POLICY_UNKNOWN_KEY_CODE.to_string(),
        key: key.to_string(),
        did_you_mean,
        path: path_str.to_string(),
        message,
    }
}

fn normalize_policy_key_to_kebab(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_sep = true;
    for ch in raw.chars() {
        if ch == '_' || ch == '-' || ch == ' ' {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !prev_sep {
            out.push('-');
        }
        out.push(ch.to_ascii_lowercase());
        prev_sep = false;
    }
    out.trim_matches('-').to_string()
}

fn suggest_managed_policy_key(
    unknown: &str,
    candidates: &[&str],
    prefix: Option<&str>,
) -> Option<String> {
    let normalized = normalize_policy_key_to_kebab(unknown);
    if normalized.is_empty() {
        return None;
    }

    let format_candidate = |candidate: &str| match prefix {
        Some(p) => format!("{p}.{candidate}"),
        None => candidate.to_string(),
    };

    for &candidate in candidates {
        if normalize_policy_key_to_kebab(candidate) == normalized {
            return Some(format_candidate(candidate));
        }
    }

    if prefix.is_none() {
        match normalized.as_str() {
            "minimum-release-age" | "min-release-age" | "min-release-age-secs" | "release-age" => {
                return Some("minimum-release-age-secs".to_string());
            }
            "min-release-age-exclude" | "minimum-release-age-excludes" => {
                return Some("minimum-release-age-exclude".to_string());
            }
            "trust-policy-ignore-after" => {
                return Some("trust-policy-ignore-after-secs".to_string());
            }
            _ => {}
        }
    }

    let mut best: Option<(&str, usize)> = None;
    for &candidate in candidates {
        let norm_cand = normalize_policy_key_to_kebab(candidate);
        if norm_cand.starts_with(&normalized) && normalized.len() >= 4 {
            let diff = norm_cand.len() - normalized.len();
            if best.is_none_or(|(_, best_d)| diff < best_d) {
                best = Some((candidate, diff));
            }
            continue;
        }
        let dist = lpm_cli_config::project_config::levenshtein_distance(&normalized, &norm_cand);
        let max_dist = (norm_cand.len() / 3).max(2);
        if dist <= max_dist && best.is_none_or(|(_, best_d)| dist < best_d) {
            best = Some((candidate, dist));
        }
    }
    best.map(|(candidate, _)| format_candidate(candidate))
}

fn managed_policy_warning_file_stamp(path: &str) -> (u64, u128) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return (0, 0);
    };
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    (meta.len(), mtime_nanos)
}

pub fn emit_managed_policy_warnings_once(status: &ManagedPolicyStatus, json_output: bool) {
    if json_output || status.warnings.is_empty() {
        return;
    }
    type EmittedWarningKey = (String, (u64, u128), String);
    static EMITTED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<EmittedWarningKey>>,
    > = std::sync::OnceLock::new();
    let seen = EMITTED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let stamp = managed_policy_warning_file_stamp(&status.path);
    let mut guard = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for warning in &status.warnings {
        if guard.insert((warning.path.clone(), stamp, warning.key.clone())) {
            lpm_cli_ui::output::warn(&warning.message);
        }
    }
}

/// `[firewall].bypass` names versions the managed policy lets past LPM
/// Firewall blocks other than malware; `[firewall].bypass-malware` names exact
/// versions it lets past malware blocks too.
fn parse_managed_firewall_bypass(
    path: &Path,
    firewall: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<Vec<ManagedFirewallBypass>, LpmError> {
    let Some(firewall) = firewall else {
        return Ok(Vec::new());
    };
    let mut rules = Vec::new();
    for (key, covers_malware) in [("bypass", false), ("bypass-malware", true)] {
        let Some(value) = firewall.get(key) else {
            continue;
        };
        let entries = value.as_array().ok_or_else(|| {
            managed_policy_error(
                path,
                format!("must set `[firewall].{key}` to an array of package specs"),
            )
        })?;
        rules.reserve(entries.len());
        for entry in entries {
            let raw = entry.as_str().ok_or_else(|| {
                managed_policy_error(path, format!("must list strings in `[firewall].{key}`"))
            })?;
            let spec = crate::firewall_bypass::FirewallBypassSpec::parse(raw).map_err(|error| {
                managed_policy_error(
                    path,
                    format!("has an invalid `[firewall].{key}` entry `{raw}`: {error}"),
                )
            })?;
            if covers_malware && spec.kind() != crate::firewall_bypass::BypassKind::Exact {
                return Err(managed_policy_error(
                    path,
                    format!(
                        "has `[firewall].{key}` entry `{raw}`, which must name an exact version"
                    ),
                ));
            }
            rules.push(ManagedFirewallBypass {
                spec: spec.to_string(),
                covers_malware,
            });
        }
    }
    Ok(rules)
}

#[cfg(any(test, all(windows, not(debug_assertions))))]
fn windows_policy_access_can_modify(mask: u32) -> bool {
    const WRITE_MASK: u32 = 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000 // GENERIC_WRITE
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100; // FILE_WRITE_ATTRIBUTES
    mask & WRITE_MASK != 0
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn canonical_policy_path_accepts_default_path_through_symlinked_parent() {
        let temp = tempfile::tempdir().unwrap();
        let real_etc = temp.path().join("private/etc");
        let link_etc = temp.path().join("etc");
        let real_lpm = real_etc.join("lpm");
        std::fs::create_dir_all(&real_lpm).unwrap();
        std::os::unix::fs::symlink(&real_etc, &link_etc).unwrap();

        let default_path = link_etc.join("lpm/security-policy.toml");
        let real_path = real_lpm.join("security-policy.toml");
        std::fs::write(&real_path, "[firewall]\nmode = \"enforce\"\n").unwrap();
        let canonical_real_path = std::fs::canonicalize(&real_path).unwrap();
        let canonical_real_lpm = std::fs::canonicalize(&real_lpm).unwrap();

        assert_eq!(
            canonical_policy_path(&default_path, &default_path).unwrap(),
            canonical_real_path
        );
        assert_eq!(
            canonical_policy_parent(&default_path, &default_path).unwrap(),
            canonical_real_lpm
        );
    }

    #[cfg(unix)]
    #[test]
    fn broken_managed_policy_symlink_error_names_policy_path() {
        let temp = tempfile::tempdir().unwrap();
        let link_path = temp.path().join("security-policy.toml");
        std::os::unix::fs::symlink(temp.path().join("missing-target.toml"), &link_path).unwrap();

        let err = canonical_policy_path(&link_path, &link_path).unwrap_err();
        let rendered = err.to_string();
        assert!(
            rendered.contains(&link_path.display().to_string()),
            "broken symlink error must name the managed policy path, got: {rendered}"
        );
    }
}

/// On a real `C:\ProgramData`, whose default entries let any user add and
/// change files in a new folder. Setting the Administrators as owner needs
/// an elevated administrator, as CI's Windows runners are.
#[cfg(all(test, windows))]
mod windows_policy_directory_tests {
    use super::*;

    struct RemoveOnDrop(PathBuf);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for aside in set_aside_beside(&self.0) {
                let _ = std::fs::remove_dir_all(&aside).or_else(|_| std::fs::remove_file(&aside));
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What reclaiming moved aside from `path`.
    fn set_aside_beside(path: &Path) -> Vec<PathBuf> {
        let prefix = format!("{}.untrusted-", path.file_name().unwrap().to_string_lossy());
        std::fs::read_dir(path.parent().unwrap())
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .filter(|aside| {
                        aside
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with(&prefix))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn scratch_policy_directory(name: &str) -> Option<RemoveOnDrop> {
        if !crate::privilege::is_elevated() {
            eprintln!("skipped: needs an elevated administrator");
            return None;
        }
        let directory = PathBuf::from(format!(
            r"C:\ProgramData\lpm-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        Some(RemoveOnDrop(directory))
    }

    pub(super) fn give_to_current_user(path: &Path) {
        let whoami = std::process::Command::new(
            lpm_common::platform::windows_system_directory()
                .unwrap()
                .join("whoami.exe"),
        )
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
        let line = String::from_utf8(whoami.stdout).unwrap();
        let sid = line.trim().rsplit(',').next().unwrap().trim_matches('"');
        let status = std::process::Command::new(
            lpm_common::platform::windows_system_directory()
                .unwrap()
                .join("icacls.exe"),
        )
        .arg(path)
        .arg("/setowner")
        .arg(format!("*{sid}"))
        .status()
        .unwrap();
        assert!(status.success());
    }

    #[test]
    fn the_policy_directory_lets_only_administrators_write() {
        let Some(directory) = scratch_policy_directory("directory") else {
            return;
        };

        // What `lpm security protect enable` made before.
        std::fs::create_dir(&directory.0).unwrap();
        assert!(
            validate_windows_admin_owned_path(&directory.0, true)
                .unwrap_err()
                .to_string()
                .contains("must not grant write access to non-administrator principals")
        );

        // Made in place, and the policy file written there, pass.
        std::fs::remove_dir(&directory.0).unwrap();
        lpm_common::owner_only::create_directory_in_place(
            &directory.0,
            WINDOWS_POLICY_DIRECTORY_SECURITY,
        )
        .unwrap();
        validate_windows_admin_owned_path(&directory.0, true).unwrap();
        let policy = directory.0.join("security-policy.toml");
        lpm_common::write_file_atomic_with_options(
            &policy,
            "[firewall]\nmode = \"enforce\"\n",
            lpm_common::AtomicWriteOptions::new()
                .unix_mode(0o644)
                .sync_file(),
        )
        .unwrap();
        validate_windows_admin_owned_path(&policy, false).unwrap();
    }

    /// NTFS honours a conditional entry, so one that lets everyone write
    /// counts as letting them write.
    #[test]
    fn a_conditional_entry_granting_write_fails_the_checks() {
        let Some(directory) = scratch_policy_directory("conditional") else {
            return;
        };
        lpm_common::owner_only::create_directory_in_place(
            &directory.0,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(XA;OICI;FA;;;WD;(Member_of {SID(WD)}))",
        )
        .unwrap();
        assert!(
            validate_windows_admin_owned_path(&directory.0, true)
                .unwrap_err()
                .to_string()
                .contains("must not have conditional")
        );
    }

    #[test]
    fn reclaiming_sets_aside_a_policy_that_fails_the_checks() {
        let Some(directory) = scratch_policy_directory("reclaim") else {
            return;
        };
        lpm_common::owner_only::create_directory_in_place(
            &directory.0,
            WINDOWS_POLICY_DIRECTORY_SECURITY,
        )
        .unwrap();
        let policy = directory.0.join("security-policy.toml");

        // A file a user owns, or an administrator's own account.
        std::fs::write(&policy, "[firewall]\nmode = \"off\"\n").unwrap();
        give_to_current_user(&policy);
        reclaim_windows_policy_location(&policy, false).unwrap();
        validate_windows_admin_owned_path(&directory.0, true).unwrap();
        assert!(!policy.exists(), "moved aside");
        assert_eq!(set_aside_beside(&policy).len(), 1);

        // A directory in its place.
        std::fs::create_dir(&policy).unwrap();
        reclaim_windows_policy_location(&policy, false).unwrap();
        assert!(!policy.exists(), "moved aside");
        assert_eq!(set_aside_beside(&policy).len(), 2);
        // Other tests in this process move things aside too.
        let reported = take_windows_policy_set_aside()
            .into_iter()
            .filter(|aside| aside.starts_with(&directory.0.display().to_string()))
            .count();
        assert_eq!(reported, 2, "both are reported");

        // A policy written by an administrator whose own account the system
        // made its owner goes to the Administrators, and then stays.
        std::fs::write(&policy, "[firewall]\nmode = \"enforce\"\n").unwrap();
        give_to_current_user(&policy);
        give_windows_policy_to_administrators(&policy).unwrap();
        validate_windows_admin_owned_path(&policy, false).unwrap();
        reclaim_windows_policy_location(&policy, false).unwrap();
        assert!(policy.exists());
        validate_windows_admin_owned_path(&policy, false).unwrap();
    }

    #[test]
    fn reclaiming_replaces_a_policy_directory_that_fails_the_checks() {
        let Some(directory) = scratch_policy_directory("aside") else {
            return;
        };
        let policy = directory.0.join("security-policy.toml");

        // Nothing is made where none was asked for.
        reclaim_windows_policy_location(&policy, false).unwrap();
        assert!(!directory.0.exists());

        // Made the old way, open to every user, with a policy in it; or a
        // user's own: moved aside with any handle still open on it, and a
        // new one made in place.
        std::fs::create_dir(&directory.0).unwrap();
        std::fs::write(&policy, "[firewall]\nmode = \"off\"\n").unwrap();
        reclaim_windows_policy_location(&policy, true).unwrap();
        validate_windows_admin_owned_path(&directory.0, true).unwrap();
        assert!(!policy.exists());
        let aside = set_aside_beside(&directory.0);
        assert_eq!(aside.len(), 1);
        assert!(aside[0].join("security-policy.toml").is_file());

        give_to_current_user(&directory.0);
        reclaim_windows_policy_location(&policy, true).unwrap();
        validate_windows_admin_owned_path(&directory.0, true).unwrap();
        assert_eq!(set_aside_beside(&directory.0).len(), 2);

        // A junction in its place is moved, not followed.
        std::fs::remove_dir(&directory.0).unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("kept"), "").unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&directory.0)
            .arg(elsewhere.path())
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        reclaim_windows_policy_location(&policy, true).unwrap();
        validate_windows_admin_owned_path(&directory.0, true).unwrap();
        assert_eq!(set_aside_beside(&directory.0).len(), 3);
        assert!(elsewhere.path().join("kept").exists());
    }

    /// The helper's record of what it moved aside is read back for its own
    /// run only, and only while no one but an administrator could have
    /// written it.
    #[test]
    fn the_record_of_what_was_moved_aside_is_read_back_for_its_run() {
        let Some(directory) = scratch_policy_directory("record") else {
            return;
        };
        let policy = directory.0.join("security-policy.toml");
        let set_aside = vec![format!("{}.untrusted-1", directory.0.display())];

        // Nothing moved aside: nothing recorded, and no directory made.
        record_windows_policy_set_aside(&policy, "first", &[]).unwrap();
        assert!(!directory.0.exists());

        // Moved aside with no directory left: one is made in place for it.
        record_windows_policy_set_aside(&policy, "first", &set_aside).unwrap();
        validate_windows_admin_owned_path(&directory.0, true).unwrap();
        assert_eq!(
            read_windows_policy_set_aside_record(&policy, "first"),
            set_aside
        );
        assert!(read_windows_policy_set_aside_record(&policy, "second").is_empty());

        // Not once an account other than the Administrators owns it.
        give_to_current_user(&directory.0.join(WINDOWS_POLICY_SET_ASIDE_RECORD));
        assert!(read_windows_policy_set_aside_record(&policy, "first").is_empty());
    }
}

#[cfg(all(test, windows))]
mod windows_set_aside_record_tests {
    use super::*;

    /// Any user can make a folder where the policy goes, with a record in
    /// it naming whatever they like; it isn't believed.
    #[test]
    fn a_record_any_user_could_write_is_not_believed() {
        let base = tempfile::tempdir().unwrap();
        let directory = base.path().join("lpm");
        std::fs::create_dir(&directory).unwrap();
        let policy = directory.join("security-policy.toml");
        std::fs::write(
            directory.join(WINDOWS_POLICY_SET_ASIDE_RECORD),
            format!("run\n{}.untrusted-1\n", directory.display()),
        )
        .unwrap();

        assert!(read_windows_policy_set_aside_record(&policy, "run").is_empty());
    }
}

#[cfg(test)]
mod access_tests {
    #[test]
    fn policy_parent_child_deletion_is_a_modifying_permission() {
        assert!(super::windows_policy_access_can_modify(0x40));
        assert!(!super::windows_policy_access_can_modify(0x1));
    }

    #[test]
    fn a_policy_failing_its_checks_keeps_its_config_code_and_says_how_to_remove_it() {
        let error = super::with_policy_recovery_hint_text(super::managed_policy_error(
            std::path::Path::new("C:\\ProgramData\\lpm\\security-policy.toml"),
            "must be owned by the Administrators",
        ));

        assert_eq!(error.error_code(), "config");
        assert_eq!(
            error.to_string(),
            "config error: managed security policy C:\\ProgramData\\lpm\\security-policy.toml must be owned by the Administrators. If no administrator set this policy, an administrator can remove it with `lpm security protect disable`"
        );
    }

    #[test]
    fn a_policy_path_that_cannot_be_read_gets_no_removal_hint() {
        let error = super::with_policy_recovery_hint_text(lpm_common::LpmError::Io(
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied"),
        ));

        assert_eq!(error.error_code(), "io");
        assert!(!error.to_string().contains("protect disable"), "{error}");
    }

    #[tokio::test]
    async fn scoped_managed_policy_cache_validates_file_stamp_and_does_not_cache_absence() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("security-policy.toml");
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([(
            super::SECURITY_POLICY_PATH_ENV,
            Some(policy_path.as_os_str().to_os_string()),
        )]);

        let cache = super::new_managed_policy_cache();
        super::scope_managed_policy_cache(cache.clone(), async {
            assert!(
                super::load_managed_policy().unwrap().is_none(),
                "missing policy file must return None"
            );

            // Creating the policy file after an initial miss must be observed immediately.
            std::fs::write(&policy_path, "minimum-release-age-secs = 86400\n").unwrap();
            let created = super::load_managed_policy().unwrap();
            assert_eq!(
                created.as_ref().and_then(|p| p.minimum_release_age_secs),
                Some(86400),
                "absence must not be cached across subsequent creation"
            );

            // Nested scopes using current_or_new_managed_policy_cache reuse the outer cache.
            let nested = super::current_or_new_managed_policy_cache();
            assert!(
                std::sync::Arc::ptr_eq(&cache, &nested),
                "current_or_new_managed_policy_cache must reuse the active task-local cache"
            );

            // Atomic replacement with a new inode/length invalidates the cached stamp.
            let replacement = dir.path().join("security-policy.toml.next");
            std::fs::write(&replacement, "minimum-release-age-secs = 172800\n").unwrap();
            std::fs::rename(&replacement, &policy_path).unwrap();
            let replaced = super::load_managed_policy().unwrap();
            assert_eq!(
                replaced.as_ref().and_then(|p| p.minimum_release_age_secs),
                Some(172800),
                "atomic policy replacement must invalidate the cached entry"
            );

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;

                let stamp_before = super::ManagedPolicyStamp::capture(&policy_path)
                    .unwrap()
                    .expect("policy stamp must exist");
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let stamp_after = super::ManagedPolicyStamp::capture(&policy_path)
                    .unwrap()
                    .expect("policy stamp must exist after parent chmod");
                assert_ne!(
                    stamp_before, stamp_after,
                    "parent directory permission change must invalidate the managed policy stamp"
                );
                assert_eq!(
                    stamp_before.matches_live(&policy_path).unwrap(),
                    Some(false),
                    "live stamp verification must detect parent chmod without canonicalize"
                );
                assert_eq!(
                    stamp_after.matches_live(&policy_path).unwrap(),
                    Some(true),
                    "live stamp verification must match unchanged direct policy path"
                );

                // Changing a canonical ancestor behind a symlinked ancestor must also
                // invalidate the stamp (matching macOS `/etc` -> `/private/etc`).
                let real_root = dir.path().join("real-root");
                let real_sub = real_root.join("etc");
                std::fs::create_dir_all(&real_sub).unwrap();
                let real_policy = real_sub.join("security-policy.toml");
                std::fs::write(&real_policy, "minimum-release-age-secs = 3600\n").unwrap();
                let link_dir = dir.path().join("linked-etc");
                std::os::unix::fs::symlink(&real_sub, &link_dir).unwrap();
                let via_symlink = link_dir.join("security-policy.toml");

                let sym_stamp_before = super::ManagedPolicyStamp::capture(&via_symlink)
                    .unwrap()
                    .expect("symlink-ancestor policy stamp must exist");
                std::fs::set_permissions(&real_root, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let sym_stamp_after = super::ManagedPolicyStamp::capture(&via_symlink)
                    .unwrap()
                    .expect("symlink-ancestor policy stamp must exist after canonical ancestor chmod");
                assert_ne!(
                    sym_stamp_before, sym_stamp_after,
                    "canonical ancestor permission change behind a symlinked parent must invalidate the managed policy stamp"
                );
                assert_eq!(
                    sym_stamp_before.matches_live(&via_symlink).unwrap(),
                    Some(false),
                    "live stamp verification must detect canonical ancestor chmod without canonicalize"
                );
                assert_eq!(
                    sym_stamp_after.matches_live(&via_symlink).unwrap(),
                    Some(true),
                    "live stamp verification must match unchanged symlinked policy path"
                );

                // When the policy path itself is a symlink, mutating its target file must
                // invalidate the live stamp even though the symlink inode itself is unchanged.
                let direct_link = dir.path().join("policy-symlink.toml");
                std::os::unix::fs::symlink(&real_policy, &direct_link).unwrap();
                let link_stamp = super::ManagedPolicyStamp::capture(&direct_link)
                    .unwrap()
                    .expect("direct symlink policy stamp must exist");
                assert_eq!(link_stamp.matches_live(&direct_link).unwrap(), Some(true));
                std::fs::write(&real_policy, "minimum-release-age-secs = 7200\n").unwrap();
                assert_eq!(
                    link_stamp.matches_live(&direct_link).unwrap(),
                    Some(false),
                    "mutating the target behind a symlinked policy path must invalidate matches_live"
                );

                // Multi-hop symlink chain: retargeting an intermediate symlink hop must
                // invalidate matches_live even though the outer link and old target stay intact.
                let other_policy = real_sub.join("other-security-policy.toml");
                std::fs::write(&other_policy, "minimum-release-age-secs = 9999\n").unwrap();
                let hop_inner = dir.path().join("policy-hop-inner.toml");
                let hop_outer = dir.path().join("policy-hop-outer.toml");
                std::os::unix::fs::symlink(&real_policy, &hop_inner).unwrap();
                std::os::unix::fs::symlink(&hop_inner, &hop_outer).unwrap();
                let multihop_stamp = super::ManagedPolicyStamp::capture(&hop_outer)
                    .unwrap()
                    .expect("multi-hop symlink policy stamp must exist");
                assert_eq!(
                    multihop_stamp.matches_live(&hop_outer).unwrap(),
                    Some(true)
                );
                std::fs::remove_file(&hop_inner).unwrap();
                std::os::unix::fs::symlink(&other_policy, &hop_inner).unwrap();
                assert_eq!(
                    multihop_stamp.matches_live(&hop_outer).unwrap(),
                    Some(false),
                    "retargeting an intermediate symlink hop must invalidate matches_live"
                );
            }

            // Deleting the policy file must immediately drop the cached entry.
            std::fs::remove_file(&policy_path).unwrap();
            assert!(
                super::load_managed_policy().unwrap().is_none(),
                "removing the policy file must clear the cached entry"
            );
        })
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_policy_stamp_and_cache_fail_closed_when_symlink_target_becomes_dangling() {
        let dir = tempfile::tempdir().unwrap();
        let real_policy = dir.path().join("real-security-policy.toml");
        std::fs::write(&real_policy, "minimum-release-age-secs = 3600\n").unwrap();
        let policy_link = dir.path().join("security-policy.toml");
        std::os::unix::fs::symlink(&real_policy, &policy_link).unwrap();

        let stamp = super::ManagedPolicyStamp::capture(&policy_link)
            .unwrap()
            .expect("symlinked policy stamp must exist");
        assert_eq!(stamp.matches_live(&policy_link).unwrap(), Some(true));

        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([(
            super::SECURITY_POLICY_PATH_ENV,
            Some(policy_link.as_os_str().to_os_string()),
        )]);
        let cache = super::new_managed_policy_cache();
        super::scope_managed_policy_cache(cache, async {
            let loaded = super::load_managed_policy().unwrap();
            assert_eq!(
                loaded.as_ref().and_then(|p| p.minimum_release_age_secs),
                Some(3600)
            );

            // Removing the target turns the cached policy path into a dangling symlink.
            std::fs::remove_file(&real_policy).unwrap();
            assert_eq!(
                stamp.matches_live(&policy_link).unwrap(),
                Some(false),
                "dangling symlink target must return Ok(Some(false)), never Ok(None)"
            );
            assert!(
                super::load_managed_policy().is_err(),
                "load_managed_policy must fail closed on a dangling symlink instead of returning Ok(None)"
            );
        })
        .await;

        // Multi-hop symlink whose intermediate hop is retargeted to a nonexistent file
        // must also report a cache mismatch rather than missing.
        let hop_target = dir.path().join("hop-target.toml");
        std::fs::write(&hop_target, "minimum-release-age-secs = 7200\n").unwrap();
        let hop_inner = dir.path().join("hop-inner.toml");
        let hop_outer = dir.path().join("hop-outer.toml");
        std::os::unix::fs::symlink(&hop_target, &hop_inner).unwrap();
        std::os::unix::fs::symlink(&hop_inner, &hop_outer).unwrap();
        let hop_stamp = super::ManagedPolicyStamp::capture(&hop_outer)
            .unwrap()
            .expect("multi-hop symlink policy stamp must exist");
        std::fs::remove_file(&hop_inner).unwrap();
        std::os::unix::fs::symlink(dir.path().join("does-not-exist.toml"), &hop_inner).unwrap();
        assert_eq!(
            hop_stamp.matches_live(&hop_outer).unwrap(),
            Some(false),
            "multi-hop symlink retargeted to a missing file must return Ok(Some(false))"
        );
    }
}
