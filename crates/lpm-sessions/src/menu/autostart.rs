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
/// installer respects a user's explicit opt-out).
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
    let default_user_home = account_home_dir().or_else(env_home_dir);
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

/// Returns the OS account home directory from the passwd database (unaffected
/// by `HOME` overrides in tests or subshells).
fn account_home_dir() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: `geteuid` has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `getpwuid_r` writes into `pwd` and `buf` with bounded length.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: `result` is non-null so `pwd` was initialized by `getpwuid_r`,
    // and `pw_dir` points into `buf` which stays live for this scope.
    let pw_dir = unsafe { (*result).pw_dir };
    if pw_dir.is_null() {
        return None;
    }
    // SAFETY: `pw_dir` is a valid NUL-terminated C string from `getpwuid_r`.
    let bytes = unsafe { std::ffi::CStr::from_ptr(pw_dir) }.to_bytes();
    if bytes.is_empty() {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
    path.is_absolute().then_some(path)
}

fn env_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn launch_agents_dir() -> Result<PathBuf, LpmError> {
    let home = env_home_dir().or_else(account_home_dir).ok_or_else(|| {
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
    let label = service_label(root);
    let agents_dir = launch_agents_dir()?;
    let path = agents_dir.join(format!("{label}.plist"));
    let exe = resolve_launch_agent_executable(root, preferred_exe)?;
    let canonical_home = root.identity();
    clear_opt_out_marker(root)?;
    let _ = write_plist_at(&label, &path, &exe, &canonical_home)?;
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
/// (used by `install.sh` so upgrades never undo a user's opt-out).
pub fn enable_if_unset(
    root: &LpmRoot,
    preferred_exe: Option<&Path>,
) -> Result<EnableIfUnsetOutcome, LpmError> {
    if is_opted_out(root) {
        return Ok(EnableIfUnsetOutcome::OptedOut(status(root)?));
    }
    Ok(EnableIfUnsetOutcome::Enabled(enable(root, preferred_exe)?))
}

/// Refreshes the LaunchAgent plist executable path when a plist is already
/// installed (e.g. after `lpm self-update` or `brew upgrade`).
///
/// Never calls `launchctl enable` so a user's manual `launchctl disable` or
/// System Settings override is never undone, and skips rewriting when the
/// plist content is already identical.
pub fn refresh_if_enabled(root: &LpmRoot, preferred_exe: Option<&Path>) -> Result<bool, LpmError> {
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    let plist_present = std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file());
    if !plist_present {
        return Ok(false);
    }
    let exe = resolve_launch_agent_executable(root, preferred_exe)?;
    let canonical_home = root.identity();
    let changed = write_plist_at(&label, &path, &exe, &canonical_home)?;
    Ok(changed)
}

/// Disables Start at login for `root` by removing its LaunchAgent plist and
/// recording an explicit opt-out marker so re-running `install.sh` respects
/// the user's choice.
///
/// Leaves any currently running menu bar process alive so toggling off in the
/// popover (or CLI) never abruptly drops the UI or active managed tunnels.
/// Only runs `launchctl bootout` when the menu's lifetime lock is positively
/// verified to be free.
pub fn disable(root: &LpmRoot) -> Result<AutostartStatus, LpmError> {
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    remove_plist_at(&path)?;
    write_opt_out_marker(root)?;
    if !skip_launchctl() {
        let menu_paths = MenuPaths::for_root(root);
        let lock_free = matches!(
            lpm_common::try_acquire_exclusive_lock(&menu_paths.lock),
            Ok(Some(_guard))
        );
        if lock_free {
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

/// Writes the rendered plist atomically if it does not exist or its contents
/// differ. Returns `true` if the file was written, `false` if unchanged.
fn write_plist_at(label: &str, path: &Path, exe: &Path, lpm_home: &Path) -> Result<bool, LpmError> {
    let content = render_plist(label, exe, lpm_home)?;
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
    let needle = format!("\"{label}\" => disabled");
    output.lines().any(|line| line.trim() == needle)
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

        assert!(write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home).unwrap());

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
    fn parse_launchctl_print_disabled_matches_exact_label_state() {
        let sample = r#"
disabled services = {
    "dev.lpm.sessions" => disabled
    "dev.lpm.sessions.12345678" => enabled
}
"#;
        assert!(parse_launchctl_print_disabled(sample, "dev.lpm.sessions"));
        assert!(!parse_launchctl_print_disabled(
            sample,
            "dev.lpm.sessions.12345678"
        ));
        assert!(!parse_launchctl_print_disabled(sample, "dev.lpm.other"));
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

        assert!(write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home).unwrap());

        use std::os::unix::fs::MetadataExt as _;
        let ino_before = std::fs::metadata(&plist_path).unwrap().ino();
        assert!(!write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home).unwrap());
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
        assert!(write_plist_at(SERVICE_LABEL, &plist_path, &exe, &home).is_err());
        assert!(remove_plist_at(&plist_path).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }
}
