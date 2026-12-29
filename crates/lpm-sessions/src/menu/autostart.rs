//! macOS LaunchAgent registration for starting the Sessions menu bar icon at
//! GUI login (`~/Library/LaunchAgents/dev.lpm.sessions.plist`).

use crate::control::MenuPaths;
use crate::private_dir::ensure_private_directory;
use lpm_common::atomic_write::{AtomicWriteOptions, write_file_atomic_with_options};
use lpm_common::{LpmError, LpmRoot};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// LaunchAgent label for the default `~/.lpm` home.
pub const SERVICE_LABEL: &str = "dev.lpm.sessions";
/// Bundle identifier of `LPM CLI.app`, shown in macOS Login Items.
pub const MACOS_BUNDLE_ID: &str = "dev.lpm.cli";
/// When set to `"1"`, skips `launchctl` calls (used by isolated tests).
const SKIP_LAUNCHCTL_ENV: &str = "LPM_SESSIONS_SKIP_LAUNCHCTL";
const PLIST_MAX_BYTES: u64 = 64 * 1024;
const PLIST_XML_MAX_BYTES: usize = 512 * 1024;
const OPT_OUT_FILE_NAME: &str = "autostart-disabled";
const AUTOSTART_LOCK_FILE_NAME: &str = "autostart.lock";

/// Current LaunchAgent state for one LPM home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartStatus {
    /// True only when the plist exists, its target executable exists, and
    /// launchd has not marked the service disabled.
    pub enabled: bool,
    pub plist_present: bool,
    pub executable_exists: bool,
    pub disabled_in_launchd: bool,
    pub opted_out: bool,
    pub label: String,
    pub plist_path: PathBuf,
    pub executable: Option<PathBuf>,
}

/// Outcome of `enable_if_unset` (used by `install.sh` so re-running the
/// installer respects a user's explicit opt-out or macOS `launchctl disable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableIfUnsetOutcome {
    Enabled(AutostartStatus),
    OptedOut(AutostartStatus),
}

/// Returns the LaunchAgent label for `root`. The real OS user's default
/// `~/.lpm` home uses `dev.lpm.sessions`; isolated or custom `LPM_HOME`
/// directories (including tests overriding `HOME`) get an 8-hex-char suffix
/// derived from `root.identity()` so they never collide with the real login
/// item in `launchd`.
pub fn service_label(root: &LpmRoot) -> String {
    let default_user_home = crate::update::operating_system_home_dir().or_else(env_home_dir);
    service_label_for_home(root, default_user_home.as_deref())
}

fn service_label_for_home(root: &LpmRoot, account_home: Option<&Path>) -> String {
    if let Some(home) = account_home
        && root.is_default_for(home)
    {
        return SERVICE_LABEL.to_string();
    }
    let identity = root.identity();
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(identity.as_os_str().as_encoded_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{SERVICE_LABEL}.{}", &digest[..8])
}

fn env_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn launch_agents_dir() -> Result<PathBuf, LpmError> {
    let home = env_home_dir()
        .or_else(crate::update::operating_system_home_dir)
        .ok_or_else(|| {
            LpmError::Sessions("could not determine HOME for LaunchAgents".to_string())
        })?;
    Ok(home.join("Library").join("LaunchAgents"))
}

pub fn plist_path(root: &LpmRoot) -> Result<PathBuf, LpmError> {
    Ok(launch_agents_dir()?.join(format!("{}.plist", service_label(root))))
}

fn opt_out_path(root: &LpmRoot) -> PathBuf {
    root.sessions_dir().join(OPT_OUT_FILE_NAME)
}

fn acquire_autostart_lock(root: &LpmRoot) -> Result<lpm_common::ExclusiveLockHandle, LpmError> {
    let sessions_dir = root.sessions_dir();
    ensure_private_directory(&sessions_dir)?;
    lpm_common::acquire_exclusive_lock(sessions_dir.join(AUTOSTART_LOCK_FILE_NAME))
}

/// Returns whether the user has explicitly disabled Start at login for `root`.
pub fn is_opted_out(root: &LpmRoot) -> bool {
    std::fs::symlink_metadata(opt_out_path(root)).is_ok_and(|meta| meta.is_file())
}

/// Returns whether Start at login is effectively enabled for `root`.
pub fn is_enabled(root: &LpmRoot) -> bool {
    status(root).is_ok_and(|s| s.enabled)
}

/// Inspects the LaunchAgent registration for `root`.
pub fn status(root: &LpmRoot) -> Result<AutostartStatus, LpmError> {
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    let disabled_in_launchd = if skip_launchctl() {
        false
    } else {
        is_disabled_in_launchd(&label)
    };
    let opted_out = is_opted_out(root);
    status_at(&label, &path, disabled_in_launchd, opted_out)
}

fn status_at(
    label: &str,
    path: &Path,
    disabled_in_launchd: bool,
    opted_out: bool,
) -> Result<AutostartStatus, LpmError> {
    let plist_present = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata.is_file(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(LpmError::Io(error)),
    };
    let executable = if plist_present {
        read_plist_bytes(path)
            .ok()
            .and_then(|bytes| parse_plist_bytes(&bytes))
            .and_then(|parsed| parsed.first_program_arg)
    } else {
        None
    };
    let executable_exists = executable.as_ref().is_some_and(|exe| exe.is_file());
    let enabled = plist_present && executable_exists && !disabled_in_launchd;
    Ok(AutostartStatus {
        enabled,
        plist_present,
        executable_exists,
        disabled_in_launchd,
        opted_out,
        label: label.to_string(),
        plist_path: path.to_path_buf(),
        executable,
    })
}

/// Enables Start at login for `root`, clearing any prior opt-out marker,
/// writing the LaunchAgent plist, and clearing any launchd disabled override.
pub fn enable(root: &LpmRoot, preferred_exe: Option<&Path>) -> Result<AutostartStatus, LpmError> {
    let _lock = acquire_autostart_lock(root)?;
    enable_locked(root, preferred_exe)
}

fn enable_locked(
    root: &LpmRoot,
    preferred_exe: Option<&Path>,
) -> Result<AutostartStatus, LpmError> {
    let label = service_label(root);
    let agents_dir = launch_agents_dir()?;
    let path = agents_dir.join(format!("{label}.plist"));
    let exe = resolve_launch_agent_executable(root, preferred_exe)?;
    let skip = skip_launchctl();
    enable_locked_at(
        root,
        &label,
        &path,
        &exe,
        |service| {
            if skip {
                Ok(())
            } else {
                enable_in_launchd(service)
            }
        },
        |service| {
            if skip {
                Ok(())
            } else {
                disable_in_launchd(service)
            }
        },
        |service| {
            if skip {
                false
            } else {
                is_disabled_in_launchd(service)
            }
        },
    )
}

fn enable_locked_at(
    root: &LpmRoot,
    label: &str,
    path: &Path,
    exe: &Path,
    enable_launchd: impl FnOnce(&str) -> Result<(), LpmError>,
    disable_launchd: impl FnOnce(&str) -> Result<(), LpmError>,
    check_disabled: impl Fn(&str) -> bool,
) -> Result<AutostartStatus, LpmError> {
    let canonical_home = root.identity();
    let no_update_check = std::env::var_os("LPM_NO_UPDATE_CHECK").is_some_and(|v| !v.is_empty());
    let previous_plist = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Some(read_plist_bytes(path)?),
        Ok(_) => {
            return Err(LpmError::Sessions(format!(
                "refusing to overwrite non-regular LaunchAgent path: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(LpmError::Io(error)),
    };
    let was_disabled = check_disabled(label);
    let _ = write_plist_at(label, path, exe, &canonical_home, no_update_check)?;

    let rollback_plist = |previous: Option<Vec<u8>>| -> Option<String> {
        match previous {
            Some(bytes) => write_file_atomic_with_options(
                path,
                &bytes,
                AtomicWriteOptions::new().unix_mode(0o644).sync_file(),
            )
            .err()
            .map(|e| format!("restore previous plist: {e}")),
            None => remove_plist_at(path)
                .err()
                .map(|e| format!("remove newly written plist: {e}")),
        }
    };

    if let Err(err) = enable_launchd(label) {
        return match rollback_plist(previous_plist) {
            Some(rb) => Err(LpmError::Sessions(format!(
                "{err}; rollback also failed: {rb}"
            ))),
            None => Err(err),
        };
    }
    if let Err(err) = clear_opt_out_marker(root) {
        let mut rollback_errors = Vec::new();
        if let Some(rb) = rollback_plist(previous_plist) {
            rollback_errors.push(rb);
        }
        if was_disabled && let Err(rb) = disable_launchd(label) {
            rollback_errors.push(format!("restore launchd disabled state: {rb}"));
        }
        return if rollback_errors.is_empty() {
            Err(err)
        } else {
            Err(LpmError::Sessions(format!(
                "{err}; rollback also failed: {}",
                rollback_errors.join("; ")
            )))
        };
    }
    let disabled_in_launchd = check_disabled(label);
    status_at(label, path, disabled_in_launchd, false)
}

/// Enables Start at login unless the user previously disabled it explicitly
/// (either via `autostart off` / the popover toggle or via macOS / `launchctl
/// disable`). Used by `install.sh` so upgrades never undo a user's opt-out.
pub fn enable_if_unset(
    root: &LpmRoot,
    preferred_exe: Option<&Path>,
) -> Result<EnableIfUnsetOutcome, LpmError> {
    let _lock = acquire_autostart_lock(root)?;
    let label = service_label(root);
    let disabled_in_launchd = if skip_launchctl() {
        false
    } else {
        is_disabled_in_launchd(&label)
    };
    let opted_out = is_opted_out(root);
    if opted_out || disabled_in_launchd {
        let path = launch_agents_dir()?.join(format!("{label}.plist"));
        return Ok(EnableIfUnsetOutcome::OptedOut(status_at(
            &label,
            &path,
            disabled_in_launchd,
            opted_out,
        )?));
    }
    Ok(EnableIfUnsetOutcome::Enabled(enable_locked(
        root,
        preferred_exe,
    )?))
}

/// Refreshes the LaunchAgent plist executable path after an applied update
/// when a plist is already installed and the user has not opted out.
///
/// Preserves the existing `LPM_NO_UPDATE_CHECK` setting, never calls
/// `launchctl enable`, and skips rewriting when the plist content is already
/// identical.
pub fn refresh_if_enabled(root: &LpmRoot, preferred_exe: Option<&Path>) -> Result<bool, LpmError> {
    let _lock = acquire_autostart_lock(root)?;
    if is_opted_out(root) {
        return Ok(false);
    }
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    let plist_present = std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file());
    if !plist_present {
        return Ok(false);
    }
    let existing_no_update_check = read_plist_bytes(&path)
        .ok()
        .and_then(|bytes| parse_plist_bytes(&bytes))
        .is_some_and(|parsed| parsed.no_update_check);
    let exe = resolve_launch_agent_executable(root, preferred_exe)?;
    let canonical_home = root.identity();
    write_plist_at(
        &label,
        &path,
        &exe,
        &canonical_home,
        existing_no_update_check,
    )
}

/// Repairs an existing LaunchAgent plist only when its registered executable
/// no longer exists on disk (e.g. after a versioned install was removed).
///
/// Leaves healthy plists untouched so running a dev build or alternate binary
/// never hijacks the user's login item.
pub fn heal_missing_executable(root: &LpmRoot) -> Result<bool, LpmError> {
    let _lock = acquire_autostart_lock(root)?;
    if is_opted_out(root) {
        return Ok(false);
    }
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    heal_missing_executable_at(&label, &path, root)
}

fn heal_missing_executable_at(label: &str, path: &Path, root: &LpmRoot) -> Result<bool, LpmError> {
    let plist_present = std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file());
    if !plist_present {
        return Ok(false);
    }
    // Never overwrite an unreadable or malformed plist.
    let Ok(existing_bytes) = read_plist_bytes(path) else {
        return Ok(false);
    };
    let Some(parsed) = parse_plist_bytes(&existing_bytes) else {
        return Ok(false);
    };
    let Some(registered_exe) = parsed.first_program_arg else {
        return Ok(false);
    };
    // Only heal when the registered executable explicitly returns NotFound.
    match std::fs::metadata(&registered_exe) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Ok(false),
    }
    let exe = resolve_launch_agent_executable(root, None)?;
    let canonical_home = root.identity();
    write_plist_at(label, path, &exe, &canonical_home, parsed.no_update_check)
}

/// Disables Start at login for `root` by removing its LaunchAgent plist and
/// recording an explicit opt-out marker so re-running `install.sh` respects
/// the user's choice.
///
/// Leaves any currently running menu bar process alive so toggling off in the
/// popover (or CLI) never abruptly drops the UI or active managed tunnels.
/// Only runs `launchctl bootout` while holding the menu's exclusive lifetime
/// lock so no concurrent menu launch can be killed.
pub fn disable(root: &LpmRoot) -> Result<AutostartStatus, LpmError> {
    let _lock = acquire_autostart_lock(root)?;
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    remove_plist_at(&path)?;
    write_opt_out_marker(root)?;
    if !skip_launchctl() {
        let menu_paths = MenuPaths::for_root(root);
        if let Ok(Some(_menu_lock_guard)) = lpm_common::try_acquire_exclusive_lock(&menu_paths.lock)
        {
            bootout_in_launchd(&label);
        }
    }
    let disabled_in_launchd = if skip_launchctl() {
        false
    } else {
        is_disabled_in_launchd(&label)
    };
    status_at(&label, &path, disabled_in_launchd, true)
}

/// Enables or disables Start at login for `root`.
pub fn set_enabled(root: &LpmRoot, enable_autostart: bool) -> Result<AutostartStatus, LpmError> {
    if enable_autostart {
        enable(root, None)
    } else {
        disable(root)
    }
}

/// Resolves the executable path to place in the LaunchAgent plist.
///
/// - For standalone `LPM CLI.app` installs, uses the real path inside the app
///   bundle (`~/.lpm/libexec/LPM CLI.app/Contents/MacOS/lpm-rs`), which is
///   both stable across upgrades and required for macOS app-bundle identity.
/// - For Homebrew Cellar installs (`.../Cellar/<formula>/<ver>/...`), prefers
///   the stable `.../opt/<formula>/...` path when it resolves to the same
///   binary so plain `brew upgrade` never leaves a dead plist behind.
pub fn resolve_launch_agent_executable(
    root: &LpmRoot,
    preferred_exe: Option<&Path>,
) -> Result<PathBuf, LpmError> {
    let resolved = if let Some(preferred) = preferred_exe {
        let canonical = std::fs::canonicalize(preferred).map_err(|error| {
            LpmError::Sessions(format!(
                "could not resolve preferred executable {}: {error}",
                preferred.display()
            ))
        })?;
        if !crate::is_safe_executable_file(&canonical) {
            return Err(LpmError::Sessions(format!(
                "refusing to register unsafe executable {}",
                canonical.display()
            )));
        }
        canonical
    } else {
        let live = crate::resolve_live_executable(Some(root)).map_err(|error| {
            LpmError::Sessions(format!("could not locate the lpm executable: {error}"))
        })?;
        if !crate::is_safe_executable_file(&live) {
            return Err(LpmError::Sessions(format!(
                "refusing to register unsafe executable {}",
                live.display()
            )));
        }
        live
    };

    Ok(stable_homebrew_opt_path(&resolved).unwrap_or(resolved))
}

/// Maps a Homebrew Cellar path (`<prefix>/Cellar/<formula>/<ver>/<tail>`) to
/// `<prefix>/opt/<formula>/<tail>` when that stable path exists and resolves
/// to the same canonical executable.
fn stable_homebrew_opt_path(canonical_exe: &Path) -> Option<PathBuf> {
    let components: Vec<_> = canonical_exe.components().collect();
    let cellar_idx = components
        .iter()
        .position(|c| c.as_os_str() == std::ffi::OsStr::new("Cellar"))?;
    // Need at least `<prefix>/Cellar/<formula>/<version>/<file>`.
    if cellar_idx + 3 >= components.len() {
        return None;
    }
    let formula = components[cellar_idx + 1].as_os_str();
    let mut candidate = PathBuf::new();
    for c in &components[..cellar_idx] {
        candidate.push(c.as_os_str());
    }
    candidate.push("opt");
    candidate.push(formula);
    for c in &components[cellar_idx + 3..] {
        candidate.push(c.as_os_str());
    }
    if std::fs::canonicalize(&candidate).ok().as_deref() == Some(canonical_exe)
        && crate::is_safe_executable_file(&candidate)
    {
        Some(candidate)
    } else {
        None
    }
}

fn write_opt_out_marker(root: &LpmRoot) -> Result<(), LpmError> {
    ensure_private_directory(&root.sessions_dir())?;
    let path = opt_out_path(root);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => return Ok(()),
        Ok(_) => {
            return Err(LpmError::Sessions(format!(
                "refusing to overwrite non-regular opt-out marker: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }
    write_file_atomic_with_options(
        &path,
        b"disabled\n",
        AtomicWriteOptions::new().owner_only().sync_file(),
    )
    .map_err(LpmError::Io)?;
    Ok(())
}

fn clear_opt_out_marker(root: &LpmRoot) -> Result<(), LpmError> {
    let path = opt_out_path(root);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => std::fs::remove_file(&path).map_err(LpmError::Io),
        Ok(_) => Err(LpmError::Sessions(format!(
            "refusing to remove non-regular opt-out marker: {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LpmError::Io(error)),
    }
}

fn read_plist_bytes(path: &Path) -> Result<Vec<u8>, LpmError> {
    let (bytes, _) =
        lpm_common::read_file_capped_unlinked(path, PLIST_MAX_BYTES).map_err(|error| {
            LpmError::Sessions(format!("could not read LaunchAgent plist: {error}"))
        })?;
    Ok(bytes)
}

#[cfg(test)]
fn read_plist_utf8(path: &Path) -> Result<String, LpmError> {
    String::from_utf8(read_plist_bytes(path)?)
        .map_err(|error| LpmError::Sessions(format!("LaunchAgent plist is not UTF-8: {error}")))
}

#[cfg(test)]
fn plist_has_no_update_check(content: &str) -> bool {
    parse_plist_bytes(content.as_bytes()).is_some_and(|parsed| parsed.no_update_check)
}

/// Writes the rendered plist atomically if it does not exist or its contents
/// differ. Returns `true` if the file was written, `false` if unchanged.
fn write_plist_at(
    label: &str,
    path: &Path,
    exe: &Path,
    lpm_home: &Path,
    no_update_check: bool,
) -> Result<bool, LpmError> {
    let content = render_plist_with_env(label, exe, lpm_home, no_update_check)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            if read_plist_bytes(path).is_ok_and(|existing| existing == content.as_bytes()) {
                return Ok(false);
            }
        }
        Ok(_) => {
            return Err(LpmError::Sessions(format!(
                "refusing to overwrite non-regular LaunchAgent path: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }

    let parent = path.parent().ok_or_else(|| {
        LpmError::Sessions(format!("invalid LaunchAgent path: {}", path.display()))
    })?;
    std::fs::create_dir_all(parent).map_err(LpmError::Io)?;

    write_file_atomic_with_options(
        path,
        content.as_bytes(),
        AtomicWriteOptions::new().unix_mode(0o644).sync_file(),
    )
    .map_err(LpmError::Io)?;

    Ok(true)
}

fn remove_plist_at(path: &Path) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            std::fs::remove_file(path).map_err(LpmError::Io)?;
        }
        Ok(_) => {
            return Err(LpmError::Sessions(format!(
                "refusing to remove non-regular LaunchAgent path: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }
    Ok(())
}

/// Renders the LaunchAgent plist XML for the Sessions menu bar item.
pub fn render_plist(label: &str, exe: &Path, lpm_home: &Path) -> Result<String, LpmError> {
    render_plist_with_env(
        label,
        exe,
        lpm_home,
        std::env::var_os("LPM_NO_UPDATE_CHECK").is_some_and(|v| !v.is_empty()),
    )
}

fn render_plist_with_env(
    label: &str,
    exe: &Path,
    lpm_home: &Path,
    no_update_check: bool,
) -> Result<String, LpmError> {
    let exe_str = exe.to_str().ok_or_else(|| {
        LpmError::Sessions("executable path is not valid UTF-8 for LaunchAgent plist".to_string())
    })?;
    let home_str = lpm_home.to_str().ok_or_else(|| {
        LpmError::Sessions("LPM_HOME path is not valid UTF-8 for LaunchAgent plist".to_string())
    })?;
    if label.chars().any(char::is_control)
        || exe_str.chars().any(char::is_control)
        || home_str.chars().any(char::is_control)
    {
        return Err(LpmError::Sessions(
            "LaunchAgent plist values cannot contain control characters".to_string(),
        ));
    }

    let bundle_block = if is_lpm_app_bundle_executable(exe) {
        format!(
            "  <key>AssociatedBundleIdentifiers</key>\n  <string>{}</string>\n",
            xml_escape(MACOS_BUNDLE_ID)
        )
    } else {
        String::new()
    };
    let no_update_block = if no_update_check {
        "    <key>LPM_NO_UPDATE_CHECK</key>\n    <string>1</string>\n"
    } else {
        ""
    };

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
{bundle_block}  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>{menu_arg}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>LPM_HOME</key>
    <string>{lpm_home}</string>
    <key>LPM_SESSIONS_QUIET_START</key>
    <string>1</string>
{no_update_block}    <key>PATH</key>
    <string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>/</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        bundle_block = bundle_block,
        exe = xml_escape(exe_str),
        menu_arg = xml_escape(super::MENU_ARGUMENT),
        lpm_home = xml_escape(home_str),
        no_update_block = no_update_block,
    ))
}

fn is_lpm_app_bundle_executable(exe: &Path) -> bool {
    let mut parts = exe.components().rev();
    matches!(
        (
            parts.next().and_then(|c| c.as_os_str().to_str()),
            parts.next().and_then(|c| c.as_os_str().to_str()),
            parts.next().and_then(|c| c.as_os_str().to_str()),
            parts.next().and_then(|c| c.as_os_str().to_str()),
        ),
        (
            Some("lpm-rs"),
            Some("MacOS"),
            Some("Contents"),
            Some("LPM CLI.app"),
        )
    )
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedPlist {
    first_program_arg: Option<PathBuf>,
    no_update_check: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlTag<'a> {
    Open(&'a str),
    Close(&'a str),
    Empty(&'a str),
}

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str) -> Self {
        let pos = usize::from(src.starts_with('\u{feff}')) * '\u{feff}'.len_utf8();
        Self { src, pos }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn skip_ws_and_comments(&mut self) -> Option<()> {
        loop {
            let trimmed = self
                .rest()
                .trim_start_matches(|c: char| c.is_ascii_whitespace());
            self.pos = self.src.len() - trimmed.len();
            if let Some(after_open) = self.rest().strip_prefix("<!--") {
                let end = after_open.find("-->")?;
                self.pos += "<!--".len() + end + "-->".len();
            } else {
                return Some(());
            }
        }
    }

    fn skip_prolog(&mut self) -> Option<()> {
        loop {
            self.skip_ws_and_comments()?;
            if let Some(after_pi) = self.rest().strip_prefix("<?") {
                let end = after_pi.find("?>")?;
                self.pos += "<?".len() + end + "?>".len();
            } else if self.rest().starts_with("<!DOCTYPE") {
                self.skip_doctype()?;
            } else {
                return Some(());
            }
        }
    }

    fn skip_doctype(&mut self) -> Option<()> {
        let bytes = self.src.as_bytes();
        let mut i = self.pos + "<!DOCTYPE".len();
        let mut quote: Option<u8> = None;
        let mut bracket_depth: usize = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else {
                match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.checked_sub(1)?,
                    b'>' if bracket_depth == 0 => {
                        self.pos = i + 1;
                        return Some(());
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        None
    }

    fn read_tag(&mut self) -> Option<XmlTag<'a>> {
        self.skip_ws_and_comments()?;
        if !self.rest().starts_with('<') {
            return None;
        }
        self.pos += 1;
        if self.rest().starts_with('/') {
            self.pos += 1;
            let name = self.read_name()?;
            let after_ws = self
                .rest()
                .trim_start_matches(|c: char| c.is_ascii_whitespace());
            self.pos = self.src.len() - after_ws.len();
            if !self.rest().starts_with('>') {
                return None;
            }
            self.pos += 1;
            return Some(XmlTag::Close(name));
        }

        let name = self.read_name()?;
        let bytes = self.src.as_bytes();
        let mut i = self.pos;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else {
                match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'<' => return None,
                    b'>' => {
                        self.pos = i + 1;
                        return Some(XmlTag::Open(name));
                    }
                    b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                        self.pos = i + 2;
                        return Some(XmlTag::Empty(name));
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        None
    }

    fn read_name(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let bytes = self.src.as_bytes();
        let first = *bytes.get(start)?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        let mut i = start + 1;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.') {
                i += 1;
            } else {
                break;
            }
        }
        self.pos = i;
        Some(&self.src[start..i])
    }

    fn read_text_until_close(&mut self, expected_tag: &str) -> Option<String> {
        let mut raw = String::new();
        loop {
            let lt = self.rest().find('<')?;
            raw.push_str(&self.rest()[..lt]);
            self.pos += lt;
            if let Some(after_open) = self.rest().strip_prefix("<!--") {
                let end = after_open.find("-->")?;
                self.pos += "<!--".len() + end + "-->".len();
                continue;
            }
            if !self.rest().starts_with("</") {
                return None;
            }
            self.pos += 2;
            let name = self.read_name()?;
            if name != expected_tag {
                return None;
            }
            let after_ws = self
                .rest()
                .trim_start_matches(|c: char| c.is_ascii_whitespace());
            self.pos = self.src.len() - after_ws.len();
            if !self.rest().starts_with('>') {
                return None;
            }
            self.pos += 1;
            return xml_unescape(&raw);
        }
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        let tag = self.read_tag()?;
        self.skip_value_after_tag(tag, depth)
    }

    fn skip_value_after_tag(&mut self, tag: XmlTag<'a>, depth: usize) -> Option<()> {
        const MAX_DEPTH: usize = 32;
        if depth > MAX_DEPTH {
            return None;
        }
        match tag {
            XmlTag::Empty("true" | "false" | "string" | "data" | "array" | "dict") => Some(()),
            XmlTag::Open("dict") => loop {
                match self.read_tag()? {
                    XmlTag::Close("dict") => return Some(()),
                    XmlTag::Open("key") => {
                        let _ = self.read_text_until_close("key")?;
                        self.skip_value(depth + 1)?;
                    }
                    _ => return None,
                }
            },
            XmlTag::Open("array") => loop {
                match self.read_tag()? {
                    XmlTag::Close("array") => return Some(()),
                    other => self.skip_value_after_tag(other, depth + 1)?,
                }
            },
            XmlTag::Open(leaf @ ("string" | "integer" | "real" | "date" | "data")) => {
                let _ = self.read_text_until_close(leaf)?;
                Some(())
            }
            _ => None,
        }
    }
}

fn xml_unescape(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let semi = after_amp.find(';')?;
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let code = u32::from_str_radix(&entity[2..], 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            _ if entity.starts_with('#') => {
                let code = entity[1..].parse::<u32>().ok()?;
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Validates and normalizes any plist format accepted by macOS (`xml1`,
/// `binary1`, CDATA, paired `<true></true>`, etc.) into canonical Apple XML1
/// via `/usr/bin/plutil`, reading only the already-bounded bytes from stdin so
/// `plutil` never opens untrusted paths.
fn normalize_plist_to_xml1(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut child = Command::new("/usr/bin/plutil")
        .env_clear()
        .args(["-convert", "xml1", "-o", "-", "--", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;

    let mut stdout_buf = Vec::new();
    let read_ok = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let _ = stdin.write_all(bytes);
        });
        let read_res = stdout
            .take((PLIST_XML_MAX_BYTES + 1) as u64)
            .read_to_end(&mut stdout_buf);
        let _ = writer.join();
        read_res.is_ok()
    });
    if !read_ok || stdout_buf.len() > PLIST_XML_MAX_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let status = child.wait().ok()?;
    if !status.success() {
        return None;
    }
    String::from_utf8(stdout_buf).ok()
}

fn parse_plist_bytes(bytes: &[u8]) -> Option<ParsedPlist> {
    let canonical_xml = normalize_plist_to_xml1(bytes)?;
    parse_canonical_xml1_plist(&canonical_xml)
}

fn parse_canonical_xml1_plist(plist: &str) -> Option<ParsedPlist> {
    let mut cursor = XmlCursor::new(plist);
    cursor.skip_prolog()?;
    if cursor.read_tag()? != XmlTag::Open("plist") {
        return None;
    }

    let mut first_program_arg = None;
    let mut no_update_check = false;

    match cursor.read_tag()? {
        XmlTag::Empty("dict") => {}
        XmlTag::Open("dict") => loop {
            match cursor.read_tag()? {
                XmlTag::Close("dict") => break,
                XmlTag::Open("key") => {
                    let key = cursor.read_text_until_close("key")?;
                    match key.as_str() {
                        "ProgramArguments" => match cursor.read_tag()? {
                            XmlTag::Empty("array") => {}
                            XmlTag::Open("array") => {
                                let mut index = 0usize;
                                loop {
                                    match cursor.read_tag()? {
                                        XmlTag::Close("array") => break,
                                        XmlTag::Open("string") if index == 0 => {
                                            let arg = cursor.read_text_until_close("string")?;
                                            if !arg.is_empty() {
                                                first_program_arg = Some(PathBuf::from(arg));
                                            }
                                            index += 1;
                                        }
                                        XmlTag::Empty("string") if index == 0 => {
                                            index += 1;
                                        }
                                        other => {
                                            cursor.skip_value_after_tag(other, 1)?;
                                            index += 1;
                                        }
                                    }
                                }
                            }
                            _ => return None,
                        },
                        "EnvironmentVariables" => match cursor.read_tag()? {
                            XmlTag::Empty("dict") => {}
                            XmlTag::Open("dict") => loop {
                                match cursor.read_tag()? {
                                    XmlTag::Close("dict") => break,
                                    XmlTag::Open("key") => {
                                        let env_key = cursor.read_text_until_close("key")?;
                                        if env_key == "LPM_NO_UPDATE_CHECK" {
                                            match cursor.read_tag()? {
                                                XmlTag::Open("string") => {
                                                    no_update_check = !cursor
                                                        .read_text_until_close("string")?
                                                        .is_empty();
                                                }
                                                XmlTag::Empty("string") => {
                                                    no_update_check = false;
                                                }
                                                other => cursor.skip_value_after_tag(other, 1)?,
                                            }
                                        } else {
                                            cursor.skip_value(1)?;
                                        }
                                    }
                                    _ => return None,
                                }
                            },
                            _ => return None,
                        },
                        _ => cursor.skip_value(0)?,
                    }
                }
                _ => return None,
            }
        },
        _ => return None,
    }

    if cursor.read_tag()? != XmlTag::Close("plist") {
        return None;
    }
    cursor.skip_ws_and_comments()?;
    if !cursor.is_eof() {
        return None;
    }

    Some(ParsedPlist {
        first_program_arg,
        no_update_check,
    })
}

#[cfg(test)]
fn parse_plist_first_arg(plist: &str) -> Option<PathBuf> {
    parse_plist_bytes(plist.as_bytes()).and_then(|parsed| parsed.first_program_arg)
}

fn skip_launchctl() -> bool {
    std::env::var_os(SKIP_LAUNCHCTL_ENV).is_some_and(|v| v == "1")
}

fn macos_gui_domain() -> String {
    // SAFETY: `getuid` has no preconditions and returns the real UID.
    format!("gui/{}", unsafe { libc::getuid() })
}

fn macos_launchctl_target(label: &str) -> String {
    format!("{}/{label}", macos_gui_domain())
}

fn parse_launchctl_print_disabled(output: &str, label: &str) -> bool {
    let modern = format!("\"{label}\" => disabled");
    let legacy = format!("\"{label}\" => true");
    output.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == modern || trimmed == legacy
    })
}

fn is_missing_launchd_domain_error(code: Option<i32>, stderr: &str) -> bool {
    matches!(code, Some(112 | 113))
        || stderr.contains("Could not find domain")
        || (code == Some(125) && stderr.contains("Domain does not support specified action"))
}

fn is_disabled_in_launchd(label: &str) -> bool {
    let domain = macos_gui_domain();
    let Ok(output) = Command::new("/bin/launchctl")
        .args(["print-disabled", &domain])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_launchctl_print_disabled(&stdout, label)
}

fn enable_in_launchd(label: &str) -> Result<(), LpmError> {
    let target = macos_launchctl_target(label);
    let output = Command::new("/bin/launchctl")
        .args(["enable", &target])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(LpmError::Io)?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    // In headless/SSH sessions with no active Aqua GUI domain, `launchctl enable
    // gui/<uid>/<label>` exits 112/113; the plist still loads at next GUI login.
    if is_missing_launchd_domain_error(output.status.code(), &stderr) {
        return Ok(());
    }
    Err(LpmError::Sessions(format!(
        "launchctl enable {target} failed ({}): {}",
        output.status,
        stderr.trim()
    )))
}

fn disable_in_launchd(label: &str) -> Result<(), LpmError> {
    let target = macos_launchctl_target(label);
    let output = Command::new("/bin/launchctl")
        .args(["disable", &target])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(LpmError::Io)?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if is_missing_launchd_domain_error(output.status.code(), &stderr) {
        return Ok(());
    }
    Err(LpmError::Sessions(format!(
        "launchctl disable {target} failed ({}): {}",
        output.status,
        stderr.trim()
    )))
}

fn bootout_in_launchd(label: &str) {
    let target = macos_launchctl_target(label);
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn default_lpm_home_uses_unsuffixed_label_and_custom_home_is_stable_before_and_after_creation()
    {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let home = temp.path();
        let default_root = LpmRoot::from_dir(home.join(".lpm"));
        assert_eq!(
            service_label_for_home(&default_root, Some(home)),
            SERVICE_LABEL
        );

        let custom_path = home.join("nonexistent-custom-lpm");
        let before_create = service_label_for_home(&LpmRoot::from_dir(&custom_path), Some(home));
        assert!(
            before_create.starts_with("dev.lpm.sessions."),
            "{before_create}"
        );
        assert_eq!(before_create.len(), SERVICE_LABEL.len() + 1 + 8);

        std::fs::create_dir_all(&custom_path).unwrap();
        let after_create = service_label_for_home(&LpmRoot::from_dir(&custom_path), Some(home));
        assert_eq!(
            before_create, after_create,
            "label must not change once custom LPM_HOME is created under /tmp"
        );
    }

    #[test]
    fn rendered_plist_sets_quiet_start_aqua_session_run_at_load_and_no_keep_alive() {
        let exe = Path::new("/Users/alice/.lpm/libexec/LPM CLI.app/Contents/MacOS/lpm-rs");
        let lpm_home = Path::new("/Users/alice/.lpm");
        let plist = render_plist_with_env(SERVICE_LABEL, exe, lpm_home, false).unwrap();

        assert!(plist.contains("<string>dev.lpm.sessions</string>"));
        assert!(plist.contains("<key>AssociatedBundleIdentifiers</key>"));
        assert!(plist.contains("<string>dev.lpm.cli</string>"));
        assert!(plist.contains("<string>internal-sessions-menu</string>"));
        assert!(plist.contains("<key>LPM_SESSIONS_QUIET_START</key>\n    <string>1</string>"));
        assert!(!plist.contains("LPM_NO_UPDATE_CHECK"));
        assert!(plist.contains("<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n  <false/>"));
        assert_eq!(parse_plist_first_arg(&plist).as_deref(), Some(exe));

        let with_opt_out = render_plist_with_env(SERVICE_LABEL, exe, lpm_home, true).unwrap();
        assert!(with_opt_out.contains("<key>LPM_NO_UPDATE_CHECK</key>\n    <string>1</string>"));
    }

    #[test]
    fn rendered_plist_omits_bundle_id_for_non_bundle_executable_and_escapes_xml() {
        let exe = Path::new("/opt/lpm & <tools>/bin/lpm's");
        let lpm_home = Path::new("/Users/a&b/.lpm");
        let plist = render_plist_with_env(SERVICE_LABEL, exe, lpm_home, false).unwrap();

        assert!(!plist.contains("AssociatedBundleIdentifiers"));
        assert!(plist.contains("/opt/lpm &amp; &lt;tools&gt;/bin/lpm&apos;s"));
        assert!(plist.contains("/Users/a&amp;b/.lpm"));
        assert_eq!(parse_plist_first_arg(&plist).as_deref(), Some(exe));
    }

    #[test]
    fn rendered_plist_rejects_control_characters() {
        let err = render_plist_with_env(
            SERVICE_LABEL,
            Path::new("/tmp/lpm\nfake"),
            Path::new("/tmp/.lpm"),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("control characters"), "{err}");
    }

    #[test]
    fn status_reports_broken_when_registered_executable_is_missing_or_launchd_disabled() {
        let temp = tempfile::tempdir().unwrap();
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        let exe = temp.path().join("bin").join("lpm");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let home = temp.path().join(".lpm");

        assert!(write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home, false).unwrap());

        let healthy = status_at(SERVICE_LABEL, &plist_path, false, false).unwrap();
        assert!(healthy.enabled);
        assert!(healthy.plist_present);
        assert!(healthy.executable_exists);

        let launchd_disabled = status_at(SERVICE_LABEL, &plist_path, true, false).unwrap();
        assert!(!launchd_disabled.enabled);
        assert!(launchd_disabled.plist_present);
        assert!(launchd_disabled.disabled_in_launchd);

        std::fs::remove_file(&exe).unwrap();
        let broken = status_at(SERVICE_LABEL, &plist_path, false, false).unwrap();
        assert!(!broken.enabled);
        assert!(broken.plist_present);
        assert!(!broken.executable_exists);
    }

    #[test]
    fn heal_missing_executable_preserves_healthy_plist_and_repairs_broken_plist() {
        let temp = tempfile::tempdir().unwrap();
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        let registered_exe = temp.path().join("installed").join("lpm");
        std::fs::create_dir_all(registered_exe.parent().unwrap()).unwrap();
        std::fs::write(&registered_exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&registered_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = LpmRoot::from_dir(temp.path().join(".lpm"));

        // Write a healthy plist with LPM_NO_UPDATE_CHECK=1.
        assert!(
            write_plist_at(
                SERVICE_LABEL,
                &plist_path,
                &registered_exe,
                &root.identity(),
                true
            )
            .unwrap()
        );

        // Startup heal must NOT overwrite a healthy plist with the test runner binary.
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        let after_healthy = read_plist_utf8(&plist_path).unwrap();
        assert_eq!(
            parse_plist_first_arg(&after_healthy).as_deref(),
            Some(registered_exe.as_path())
        );

        // Once the registered executable disappears, startup heal repairs it and
        // preserves LPM_NO_UPDATE_CHECK=1.
        std::fs::remove_file(&registered_exe).unwrap();
        assert!(heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        let after_repair = read_plist_utf8(&plist_path).unwrap();
        assert!(
            plist_has_no_update_check(&after_repair),
            "repair must preserve existing LPM_NO_UPDATE_CHECK"
        );
        assert_ne!(
            parse_plist_first_arg(&after_repair).as_deref(),
            Some(registered_exe.as_path())
        );

        // A binary or unparseable plist must never be overwritten by startup heal.
        let binary_plist = b"bplist00\x00\x01\x02\x03not-utf8-\xff";
        std::fs::write(&plist_path, binary_plist).unwrap();
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(std::fs::read(&plist_path).unwrap(), binary_plist);
    }

    #[test]
    fn parse_plist_ignores_xml_comments_and_rejects_malformed_xml() {
        let temp = tempfile::tempdir().unwrap();
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        std::fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
        let real_exe = temp.path().join("real").join("lpm");
        std::fs::create_dir_all(real_exe.parent().unwrap()).unwrap();
        std::fs::write(&real_exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&real_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = LpmRoot::from_dir(temp.path().join(".lpm"));

        // Commented-out stale <string> both before ProgramArguments and inside
        // <array> must not fool startup heal into overwriting a healthy plist.
        let commented = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- <key>ProgramArguments</key><array><string>/gone/before/lpm</string></array> -->
  <key>Label</key>
  <string>dev.lpm.sessions</string>
  <key>ProgramArguments</key>
  <array>
    <!-- <string>/gone/inside/lpm</string> -->
    <string>{}</string>
    <string>internal-sessions-menu</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <!-- <key>LPM_NO_UPDATE_CHECK</key><string>1</string> -->
    <key>LPM_HOME</key>
    <string>{}</string>
  </dict>
</dict>
</plist>
"#,
            xml_escape(real_exe.to_str().unwrap()),
            xml_escape(root.identity().to_str().unwrap()),
        );
        assert_eq!(
            parse_plist_first_arg(&commented).as_deref(),
            Some(real_exe.as_path())
        );
        assert!(!plist_has_no_update_check(&commented));

        std::fs::write(&plist_path, &commented).unwrap();
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(read_plist_utf8(&plist_path).unwrap(), commented);

        // Truncated or structurally invalid XML must return None and leave the
        // file untouched.
        let malformed =
            "<plist version=\"1.0\"><dict><key>ProgramArguments</key><string>/gone/lpm</string>";
        assert_eq!(parse_plist_first_arg(malformed), None);
        std::fs::write(&plist_path, malformed).unwrap();
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(read_plist_utf8(&plist_path).unwrap(), malformed);

        // Valid UTF-8 XML without ProgramArguments must leave the file untouched.
        let without_args = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>dev.lpm.sessions</string></dict></plist>"#;
        assert_eq!(parse_plist_first_arg(without_args), None);
        std::fs::write(&plist_path, without_args).unwrap();
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(read_plist_utf8(&plist_path).unwrap(), without_args);

        // Single-pass XML entity unescaping preserves literal entity-like text.
        let escaped = render_plist_with_env(
            SERVICE_LABEL,
            Path::new("/tmp/a&lt;b/lpm"),
            &root.identity(),
            false,
        )
        .unwrap();
        assert_eq!(
            parse_plist_first_arg(&escaped).as_deref(),
            Some(Path::new("/tmp/a&lt;b/lpm"))
        );

        // Valid plists with <true></true> and CDATA strings must parse and
        // preserve LPM_NO_UPDATE_CHECK=1 (matching macOS plutil).
        let cdata_and_paired_bool = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.lpm.sessions</string>
  <key>RunAtLoad</key>
  <true></true>
  <key>ProgramArguments</key>
  <array>
    <string><![CDATA[{}]]></string>
    <string>internal-sessions-menu</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>LPM_NO_UPDATE_CHECK</key>
    <string>1</string>
  </dict>
</dict>
</plist>
"#,
            real_exe.to_str().unwrap(),
        );
        assert_eq!(
            parse_plist_first_arg(&cdata_and_paired_bool).as_deref(),
            Some(real_exe.as_path())
        );
        assert!(plist_has_no_update_check(&cdata_and_paired_bool));

        // Malformed XML rejected by plutil (entity split across comment or
        // invalid integer) must return None and never trigger startup heal.
        let split_entity = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ProgramArguments</key><array><string>/gone/&amp<!-- -->;lpm</string></array></dict></plist>"#;
        assert_eq!(parse_plist_first_arg(split_entity), None);
        std::fs::write(&plist_path, split_entity).unwrap();
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(read_plist_utf8(&plist_path).unwrap(), split_entity);

        let bad_integer = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ThrottleInterval</key><integer>oops</integer><key>ProgramArguments</key><array><string>/gone/lpm</string></array></dict></plist>"#;
        assert_eq!(parse_plist_first_arg(bad_integer), None);
        std::fs::write(&plist_path, bad_integer).unwrap();
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(read_plist_utf8(&plist_path).unwrap(), bad_integer);

        // A valid binary plist accepted by plutil is parsed accurately for
        // status, left untouched when healthy, and preserves LPM_NO_UPDATE_CHECK
        // if healed.
        std::fs::write(&plist_path, &cdata_and_paired_bool).unwrap();
        let convert_status = Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1"])
            .arg(&plist_path)
            .status()
            .unwrap();
        assert!(convert_status.success());
        let binary_bytes = std::fs::read(&plist_path).unwrap();
        assert!(binary_bytes.starts_with(b"bplist00"));

        let binary_status = status_at(SERVICE_LABEL, &plist_path, false, false).unwrap();
        assert!(binary_status.enabled);
        assert_eq!(
            binary_status.executable.as_deref(),
            Some(real_exe.as_path())
        );
        assert!(!heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        assert_eq!(std::fs::read(&plist_path).unwrap(), binary_bytes);

        // Once the binary plist's executable disappears, healing repairs it
        // while preserving LPM_NO_UPDATE_CHECK=1.
        std::fs::remove_file(&real_exe).unwrap();
        assert!(heal_missing_executable_at(SERVICE_LABEL, &plist_path, &root).unwrap());
        let healed_binary = read_plist_utf8(&plist_path).unwrap();
        assert!(plist_has_no_update_check(&healed_binary));
        assert_ne!(
            parse_plist_first_arg(&healed_binary).as_deref(),
            Some(real_exe.as_path())
        );
    }

    #[test]
    fn stable_homebrew_opt_path_rewrites_cellar_version_to_opt_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let cellar_bin = temp.path().join("Cellar/lpm/0.91.0/bin/lpm");
        std::fs::create_dir_all(cellar_bin.parent().unwrap()).unwrap();
        std::fs::write(&cellar_bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&cellar_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let opt_dir = temp.path().join("opt");
        std::fs::create_dir_all(&opt_dir).unwrap();
        std::os::unix::fs::symlink(temp.path().join("Cellar/lpm/0.91.0"), opt_dir.join("lpm"))
            .unwrap();

        let canonical = std::fs::canonicalize(&cellar_bin).unwrap();
        let stable = stable_homebrew_opt_path(&canonical).unwrap();
        assert!(
            stable.ends_with("opt/lpm/bin/lpm"),
            "expected opt symlink path, got {}",
            stable.display()
        );
    }

    #[test]
    fn parse_launchctl_print_disabled_matches_modern_and_legacy_formats() {
        let sample = r#"
disabled services = {
    "dev.lpm.sessions" => disabled
    "dev.lpm.sessions.oldmacos" => true
    "dev.lpm.sessions.12345678" => enabled
    "dev.lpm.sessions.falseentry" => false
}
"#;
        assert!(parse_launchctl_print_disabled(sample, "dev.lpm.sessions"));
        assert!(parse_launchctl_print_disabled(
            sample,
            "dev.lpm.sessions.oldmacos"
        ));
        assert!(!parse_launchctl_print_disabled(
            sample,
            "dev.lpm.sessions.12345678"
        ));
        assert!(!parse_launchctl_print_disabled(
            sample,
            "dev.lpm.sessions.falseentry"
        ));
        assert!(!parse_launchctl_print_disabled(sample, "dev.lpm.other"));
    }

    #[test]
    fn missing_launchd_domain_error_recognizes_headless_exit_codes_and_message() {
        assert!(is_missing_launchd_domain_error(Some(112), ""));
        assert!(is_missing_launchd_domain_error(Some(113), ""));
        assert!(is_missing_launchd_domain_error(
            Some(1),
            "Could not find domain for user gui/501"
        ));
        assert!(!is_missing_launchd_domain_error(
            Some(1),
            "permission denied"
        ));
    }

    #[test]
    fn opt_out_marker_persists_until_cleared_and_refuses_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("home"));
        assert!(!is_opted_out(&root));

        write_opt_out_marker(&root).unwrap();
        assert!(is_opted_out(&root));

        clear_opt_out_marker(&root).unwrap();
        assert!(!is_opted_out(&root));

        let target = temp.path().join("outside");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, opt_out_path(&root)).unwrap();
        assert!(write_opt_out_marker(&root).is_err());
        assert!(clear_opt_out_marker(&root).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn write_and_remove_plist_is_idempotent_and_refuses_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        let exe = temp.path().join("lpm-rs");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let home = temp.path().join(".lpm");

        assert!(write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home, false).unwrap());

        use std::os::unix::fs::MetadataExt as _;
        let ino_before = std::fs::metadata(&plist_path).unwrap().ino();
        assert!(!write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home, false).unwrap());
        let ino_after = std::fs::metadata(&plist_path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "unchanged plist should not be rewritten"
        );

        remove_plist_at(&plist_path).unwrap();
        assert!(!plist_path.exists());
        // Removing again when absent is a no-op.
        remove_plist_at(&plist_path).unwrap();

        // Symlink at target path must be refused on both write and remove.
        let target = temp.path().join("outside.plist");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &plist_path).unwrap();
        assert!(write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home, false).is_err());
        assert!(remove_plist_at(&plist_path).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn launchctl_missing_domain_detector_handles_exit_125_in_headless_ssh_sessions() {
        assert!(is_missing_launchd_domain_error(
            Some(125),
            "Domain does not support specified action"
        ));
        assert!(is_missing_launchd_domain_error(Some(112), ""));
        assert!(is_missing_launchd_domain_error(Some(113), ""));
        assert!(!is_missing_launchd_domain_error(
            Some(1),
            "permission denied"
        ));
    }

    #[test]
    fn failed_autostart_enable_restores_previous_plist_and_preserves_opt_out_marker() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("home"));
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        std::fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
        std::fs::write(&plist_path, b"<plist>previous</plist>").unwrap();
        let exe = temp.path().join("lpm-rs");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        write_opt_out_marker(&root).unwrap();

        let err = enable_locked_at(
            &root,
            SERVICE_LABEL,
            &plist_path,
            &exe,
            |_| Err(LpmError::Sessions("launchctl enable failed".into())),
            |_| Ok(()),
            |_| false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("launchctl enable failed"), "{err}");
        assert_eq!(
            std::fs::read(&plist_path).unwrap(),
            b"<plist>previous</plist>",
            "failed enable must restore previous plist atomically"
        );
        assert!(
            is_opted_out(&root),
            "failed enable must preserve prior opt-out marker"
        );
    }

    #[test]
    fn failed_opt_out_marker_removal_rolls_back_plist_and_launchd_disabled_state() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("home"));
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        std::fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
        std::fs::write(&plist_path, b"<plist>previous</plist>").unwrap();
        let exe = temp.path().join("lpm-rs");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Replace opt-out marker with a directory so clearing it fails.
        std::fs::create_dir_all(opt_out_path(&root)).unwrap();

        let mut disable_called = false;
        let err = enable_locked_at(
            &root,
            SERVICE_LABEL,
            &plist_path,
            &exe,
            |_| Ok(()),
            |_| {
                disable_called = true;
                Ok(())
            },
            |_| true,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("non-regular opt-out marker"),
            "{err}"
        );
        assert_eq!(
            std::fs::read(&plist_path).unwrap(),
            b"<plist>previous</plist>",
            "failed opt-out clear must restore previous plist"
        );
        assert!(
            disable_called,
            "failed opt-out clear must re-disable launchd when it was previously disabled"
        );
    }
}
