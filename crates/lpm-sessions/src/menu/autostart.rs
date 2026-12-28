//! macOS LaunchAgent registration for starting the Sessions menu bar icon at
//! GUI login (`~/Library/LaunchAgents/dev.lpm.sessions.plist`).

use crate::control::{self, MenuPaths, Operation};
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

/// Current LaunchAgent state for one LPM home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub label: String,
    pub plist_path: PathBuf,
    pub executable: Option<PathBuf>,
}

/// Returns the LaunchAgent label for `root`. The default `~/.lpm` home uses
/// `dev.lpm.sessions`; custom `LPM_HOME` directories get an 8-hex-char suffix
/// so isolated homes never collide with the user's real login item.
pub fn service_label(root: &LpmRoot) -> String {
    service_label_for_home(root.root(), user_home_dir().as_deref())
}

fn service_label_for_home(lpm_home: &Path, user_home: Option<&Path>) -> String {
    let canonical = std::fs::canonicalize(lpm_home).unwrap_or_else(|_| lpm_home.to_path_buf());
    if let Some(default_home) = user_home.map(|home| home.join(".lpm")) {
        let default_canonical = std::fs::canonicalize(&default_home).unwrap_or(default_home);
        if canonical == default_canonical {
            return SERVICE_LABEL.to_string();
        }
    }
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_os_str().as_encoded_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{SERVICE_LABEL}.{}", &digest[..8])
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn launch_agents_dir() -> Result<PathBuf, LpmError> {
    let home = user_home_dir().ok_or_else(|| {
        LpmError::Sessions("could not determine HOME for LaunchAgents".to_string())
    })?;
    Ok(home.join("Library").join("LaunchAgents"))
}

pub fn plist_path(root: &LpmRoot) -> Result<PathBuf, LpmError> {
    Ok(launch_agents_dir()?.join(format!("{}.plist", service_label(root))))
}

/// Returns whether Start at login is enabled for `root`.
pub fn is_enabled(root: &LpmRoot) -> bool {
    status(root).is_ok_and(|s| s.enabled)
}

/// Inspects the LaunchAgent registration for `root`.
pub fn status(root: &LpmRoot) -> Result<AutostartStatus, LpmError> {
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    status_at(&label, &path)
}

fn status_at(label: &str, path: &Path) -> Result<AutostartStatus, LpmError> {
    let enabled = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata.is_file(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(LpmError::Io(error)),
    };
    let executable = if enabled {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|content| parse_plist_first_arg(&content))
    } else {
        None
    };
    Ok(AutostartStatus {
        enabled,
        label: label.to_string(),
        plist_path: path.to_path_buf(),
        executable,
    })
}

/// Enables Start at login for `root`, writing the LaunchAgent plist pointing
/// at the real executable (inside `LPM CLI.app` when present) and ensuring
/// launchd does not keep the label disabled.
pub fn enable(root: &LpmRoot, preferred_exe: Option<&Path>) -> Result<AutostartStatus, LpmError> {
    let label = service_label(root);
    let agents_dir = launch_agents_dir()?;
    let path = agents_dir.join(format!("{label}.plist"));
    let exe = resolve_launch_agent_executable(root, preferred_exe)?;
    let canonical_home = root.identity();
    let status = write_plist_at(&label, &path, &exe, &canonical_home)?;
    if !skip_launchctl() {
        enable_in_launchd(&label);
    }
    Ok(status)
}

/// Refreshes the LaunchAgent plist if Start at login is already enabled
/// (for example after `lpm self-update` moves a Homebrew or Cargo executable).
/// Does nothing when autostart is disabled, and avoids rewriting when the
/// plist content is already identical.
pub fn refresh_if_enabled(root: &LpmRoot, preferred_exe: Option<&Path>) -> Result<bool, LpmError> {
    if !is_enabled(root) {
        return Ok(false);
    }
    let _ = enable(root, preferred_exe)?;
    Ok(true)
}

/// Disables Start at login for `root` by removing its LaunchAgent plist.
///
/// Leaves any currently running menu bar process alive so toggling off in the
/// popover (or CLI) never abruptly drops the UI or active managed tunnels.
/// When no menu is running, also runs `launchctl bootout` to clear any stale
/// job record.
pub fn disable(root: &LpmRoot) -> Result<AutostartStatus, LpmError> {
    let label = service_label(root);
    let path = launch_agents_dir()?.join(format!("{label}.plist"));
    let status = remove_plist_at(&label, &path)?;
    if !skip_launchctl() {
        let menu_running = matches!(
            control::request(&MenuPaths::for_root(root), Operation::Hello),
            Ok(Some(_))
        );
        if !menu_running {
            bootout_in_launchd(&label);
        }
    }
    Ok(status)
}

/// Enables or disables Start at login for `root`.
pub fn set_enabled(root: &LpmRoot, enable_autostart: bool) -> Result<AutostartStatus, LpmError> {
    if enable_autostart {
        enable(root, None)
    } else {
        disable(root)
    }
}

/// Resolves the real executable path to place in the LaunchAgent plist.
///
/// macOS only treats the menu process as part of `LPM CLI.app` when launched
/// through the executable's real path inside the bundle, not a symlink.
pub fn resolve_launch_agent_executable(
    root: &LpmRoot,
    preferred_exe: Option<&Path>,
) -> Result<PathBuf, LpmError> {
    if let Some(preferred) = preferred_exe
        && let Ok(canonical) = std::fs::canonicalize(preferred)
        && canonical.is_file()
    {
        return Ok(canonical);
    }
    let bundle_exe = root
        .root()
        .join("libexec")
        .join("LPM CLI.app")
        .join("Contents")
        .join("MacOS")
        .join("lpm-rs");
    if let Ok(bundle_canonical) = std::fs::canonicalize(&bundle_exe)
        && bundle_canonical.is_file()
    {
        if let Ok(current_canonical) = std::env::current_exe().and_then(std::fs::canonicalize) {
            if current_canonical == bundle_canonical {
                return Ok(bundle_canonical);
            }
        } else {
            return Ok(bundle_canonical);
        }
    }
    crate::resolve_live_executable(Some(root)).map_err(|error| {
        LpmError::Sessions(format!("could not locate the lpm executable: {error}"))
    })
}

fn write_plist_at(
    label: &str,
    path: &Path,
    exe: &Path,
    lpm_home: &Path,
) -> Result<AutostartStatus, LpmError> {
    let content = render_plist(label, exe, lpm_home)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            if std::fs::read_to_string(path).is_ok_and(|existing| existing == content) {
                return Ok(AutostartStatus {
                    enabled: true,
                    label: label.to_string(),
                    plist_path: path.to_path_buf(),
                    executable: Some(exe.to_path_buf()),
                });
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

    Ok(AutostartStatus {
        enabled: true,
        label: label.to_string(),
        plist_path: path.to_path_buf(),
        executable: Some(exe.to_path_buf()),
    })
}

fn remove_plist_at(label: &str, path: &Path) -> Result<AutostartStatus, LpmError> {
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

    Ok(AutostartStatus {
        enabled: false,
        label: label.to_string(),
        plist_path: path.to_path_buf(),
        executable: None,
    })
}

/// Renders the LaunchAgent plist XML for the Sessions menu bar item.
pub fn render_plist(label: &str, exe: &Path, lpm_home: &Path) -> Result<String, LpmError> {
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
    <key>PATH</key>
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

fn macos_launchctl_target(label: &str) -> String {
    // SAFETY: `getuid` has no preconditions and returns the real UID.
    format!("gui/{}/{label}", unsafe { libc::getuid() })
}

fn enable_in_launchd(label: &str) {
    let target = macos_launchctl_target(label);
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &target])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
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
    fn default_lpm_home_uses_unsuffixed_label_and_custom_home_is_isolated() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let default_lpm = home.join(".lpm");
        let custom_lpm = home.join("custom-lpm");
        std::fs::create_dir_all(&default_lpm).unwrap();
        std::fs::create_dir_all(&custom_lpm).unwrap();

        assert_eq!(
            service_label_for_home(&default_lpm, Some(home)),
            SERVICE_LABEL
        );
        let custom_label = service_label_for_home(&custom_lpm, Some(home));
        assert!(
            custom_label.starts_with("dev.lpm.sessions."),
            "{custom_label}"
        );
        assert_eq!(custom_label.len(), SERVICE_LABEL.len() + 1 + 8);
    }

    #[test]
    fn rendered_plist_sets_aqua_session_run_at_load_and_no_keep_alive() {
        let exe = Path::new("/Users/alice/.lpm/libexec/LPM CLI.app/Contents/MacOS/lpm-rs");
        let lpm_home = Path::new("/Users/alice/.lpm");
        let plist = render_plist(SERVICE_LABEL, exe, lpm_home).unwrap();

        assert!(plist.contains("<string>dev.lpm.sessions</string>"));
        assert!(plist.contains("<key>AssociatedBundleIdentifiers</key>"));
        assert!(plist.contains("<string>dev.lpm.cli</string>"));
        assert!(plist.contains("<string>internal-sessions-menu</string>"));
        assert!(plist.contains("<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n  <false/>"));
        assert_eq!(parse_plist_first_arg(&plist).as_deref(), Some(exe));
    }

    #[test]
    fn rendered_plist_omits_bundle_id_for_non_bundle_executable_and_escapes_xml() {
        let exe = Path::new("/opt/lpm & <tools>/bin/lpm's");
        let lpm_home = Path::new("/Users/a&b/.lpm");
        let plist = render_plist(SERVICE_LABEL, exe, lpm_home).unwrap();

        assert!(!plist.contains("AssociatedBundleIdentifiers"));
        assert!(plist.contains("/opt/lpm &amp; &lt;tools&gt;/bin/lpm&apos;s"));
        assert!(plist.contains("/Users/a&amp;b/.lpm"));
        assert_eq!(parse_plist_first_arg(&plist).as_deref(), Some(exe));
    }

    #[test]
    fn rendered_plist_rejects_control_characters() {
        let err = render_plist(
            SERVICE_LABEL,
            Path::new("/tmp/lpm\nfake"),
            Path::new("/tmp/.lpm"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("control characters"), "{err}");
    }

    #[test]
    fn write_and_remove_plist_is_atomic_idempotent_and_refuses_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let plist_path = temp
            .path()
            .join("LaunchAgents")
            .join("dev.lpm.sessions.plist");
        let exe = Path::new("/Users/alice/.lpm/libexec/LPM CLI.app/Contents/MacOS/lpm-rs");
        let home = Path::new("/Users/alice/.lpm");

        let created = write_plist_at(SERVICE_LABEL, &plist_path, exe, home).unwrap();
        assert!(created.enabled);
        assert_eq!(created.executable.as_deref(), Some(exe));
        assert!(status_at(SERVICE_LABEL, &plist_path).unwrap().enabled);

        // Second write with identical content succeeds without changing inode.
        use std::os::unix::fs::MetadataExt as _;
        let ino_before = std::fs::metadata(&plist_path).unwrap().ino();
        write_plist_at(SERVICE_LABEL, &plist_path, exe, home).unwrap();
        let ino_after = std::fs::metadata(&plist_path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "unchanged plist should not be rewritten"
        );

        let removed = remove_plist_at(SERVICE_LABEL, &plist_path).unwrap();
        assert!(!removed.enabled);
        assert!(!plist_path.exists());

        // Removing again when already absent is a no-op.
        assert!(!remove_plist_at(SERVICE_LABEL, &plist_path).unwrap().enabled);

        // Symlink at target path must be refused on both write and remove.
        let target = temp.path().join("outside.plist");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &plist_path).unwrap();
        assert!(write_plist_at(SERVICE_LABEL, &plist_path, exe, home).is_err());
        assert!(remove_plist_at(SERVICE_LABEL, &plist_path).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }
}
