//! macOS LaunchAgent registration for starting the Sessions menu bar icon at
//! GUI login (`~/Library/LaunchAgents/dev.lpm.sessions.plist`).

use crate::control::MenuPaths;
use crate::private_dir::ensure_private_directory;
use lpm_common::{LpmError, LpmRoot};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// LaunchAgent label for the default `~/.lpm` home.
pub const SERVICE_LABEL: &str = "dev.lpm.sessions";
/// Bundle identifier of `LPM CLI.app`, shown in macOS Login Items.
pub const MACOS_BUNDLE_ID: &str = "dev.lpm.cli";
/// When set to `"1"`, skips `launchctl` calls (used by isolated tests).
const SKIP_LAUNCHCTL_ENV: &str = "LPM_SESSIONS_SKIP_LAUNCHCTL";
const PLIST_MAX_BYTES: u64 = 64 * 1024;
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
        read_plist_utf8(path)
            .ok()
            .and_then(|content| parse_plist_first_arg(&content))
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
    let canonical_home = root.identity();
    let no_update_check = std::env::var_os("LPM_NO_UPDATE_CHECK").is_some_and(|v| !v.is_empty());
    clear_opt_out_marker(root)?;
    let _ = write_plist_at(&label, &path, &exe, &canonical_home, no_update_check)?;
    if !skip_launchctl() {
        enable_in_launchd(&label)?;
    }
    let disabled_in_launchd = if skip_launchctl() {
        false
    } else {
        is_disabled_in_launchd(&label)
    };
    status_at(&label, &path, disabled_in_launchd, false)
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
    let existing_no_update_check = read_plist_utf8(&path)
        .ok()
        .is_some_and(|content| plist_has_no_update_check(&content));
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
    // Never overwrite a binary, transiently unreadable, or unparseable plist.
    let Ok(existing_content) = read_plist_utf8(path) else {
        return Ok(false);
    };
    let Some(registered_exe) = parse_plist_first_arg(&existing_content) else {
        return Ok(false);
    };
    // Only heal when the registered executable explicitly returns NotFound.
    match std::fs::metadata(&registered_exe) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Ok(false),
    }
    let existing_no_update_check = plist_has_no_update_check(&existing_content);
    let exe = resolve_launch_agent_executable(root, None)?;
    let canonical_home = root.identity();
    write_plist_at(label, path, &exe, &canonical_home, existing_no_update_check)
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
    let parent = path.parent().ok_or_else(|| {
        LpmError::Sessions(format!("invalid opt-out marker path: {}", path.display()))
    })?;
    let temp = parent.join(format!(
        ".{OPT_OUT_FILE_NAME}.tmp.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(b"disabled\n")?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, &path)?;
        Ok(())
    })();
    if let Err(error) = write_res {
        let _ = std::fs::remove_file(&temp);
        return Err(LpmError::Io(error));
    }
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

fn read_plist_utf8(path: &Path) -> Result<String, LpmError> {
    let (bytes, _) =
        lpm_common::read_file_capped_unlinked(path, PLIST_MAX_BYTES).map_err(|error| {
            LpmError::Sessions(format!("could not read LaunchAgent plist: {error}"))
        })?;
    String::from_utf8(bytes)
        .map_err(|error| LpmError::Sessions(format!("LaunchAgent plist is not UTF-8: {error}")))
}

fn plist_has_no_update_check(content: &str) -> bool {
    content.contains("<key>LPM_NO_UPDATE_CHECK</key>")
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
            if read_plist_utf8(path).is_ok_and(|existing| existing == content) {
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

    let temp_name = format!(
        ".{label}.plist.tmp.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    );
    let temp_path = parent.join(temp_name);
    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp_path, path)?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(LpmError::Io(error));
    }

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

fn parse_plist_first_arg(plist: &str) -> Option<PathBuf> {
    let idx = plist.find("<key>ProgramArguments</key>")?;
    let rest = &plist[idx..];
    let start = rest.find("<string>")? + "<string>".len();
    let tail = &rest[start..];
    let end = tail.find("</string>")?;
    let raw = &tail[..end];
    let unescaped = raw
        .replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&");
    Some(PathBuf::from(unescaped))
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
    matches!(code, Some(112 | 113)) || stderr.contains("Could not find domain")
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
}
