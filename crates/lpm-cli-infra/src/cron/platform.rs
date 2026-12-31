//! Cross-platform OS scheduler registration for the single per-user LPM cron
//! dispatcher (`dev.lpm.cron` on macOS, `lpm-cron.timer` + `.service` or user
//! `crontab` fallback on Linux, `\LPM Cron (<SID>)` on Windows).
//!
//! No user-authored job names, commands, or environment values are ever written
//! into OS scheduler manifests — only the stable `lpm` binary path, `LPM_HOME`,
//! and integer wake hints.

use crate::user_service;
use lpm_common::LpmError;
use lpm_cron::WakeHints;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use std::process::Command;

#[cfg(any(test, target_os = "macos"))]
pub const CRON_SERVICE_LABEL: &str = "dev.lpm.cron";
#[cfg(any(test, target_os = "linux"))]
pub const LINUX_CRON_UNIT_BASE: &str = "lpm-cron";
#[cfg(any(test, target_os = "linux"))]
const CRONTAB_BEGIN_MARKER: &str = "# >>> lpm cron (do not edit) >>>";
#[cfg(any(test, target_os = "linux"))]
const CRONTAB_END_MARKER: &str = "# <<< lpm cron <<<";

/// Returns a deterministic 8-hex-char suffix when `lpm_home` is not the user's
/// default `~/.lpm` directory so isolated `LPM_HOME` environments never collide
/// with or overwrite the user's real OS dispatcher entry.
fn home_dispatcher_suffix(lpm_home: &Path) -> Option<String> {
    let canonical = std::fs::canonicalize(lpm_home).unwrap_or_else(|_| lpm_home.to_path_buf());
    if let Some(default_home) = dirs::home_dir().map(|h| h.join(".lpm")) {
        let default_canonical = std::fs::canonicalize(&default_home).unwrap_or(default_home);
        if canonical == default_canonical {
            return None;
        }
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    Some(digest[..8].to_string())
}

#[cfg(any(test, target_os = "macos"))]
pub fn macos_cron_service_label(lpm_home: &Path) -> String {
    match home_dispatcher_suffix(lpm_home) {
        None => CRON_SERVICE_LABEL.to_string(),
        Some(suffix) => format!("{CRON_SERVICE_LABEL}.{suffix}"),
    }
}

#[cfg(any(test, target_os = "linux"))]
pub fn linux_cron_unit_base(lpm_home: &Path) -> String {
    match home_dispatcher_suffix(lpm_home) {
        None => LINUX_CRON_UNIT_BASE.to_string(),
        Some(suffix) => format!("{LINUX_CRON_UNIT_BASE}-{suffix}"),
    }
}

#[cfg(any(test, target_os = "linux"))]
pub fn linux_crontab_markers(lpm_home: &Path) -> (String, String) {
    match home_dispatcher_suffix(lpm_home) {
        None => (
            CRONTAB_BEGIN_MARKER.to_string(),
            CRONTAB_END_MARKER.to_string(),
        ),
        Some(suffix) => (
            format!("# >>> lpm cron ({suffix}) (do not edit) >>>"),
            format!("# <<< lpm cron ({suffix}) <<<"),
        ),
    }
}

/// Which OS scheduler backend is active for this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SchedulerBackendKind {
    Launchd,
    SystemdUser,
    Crontab,
    WindowsTaskScheduler,
    Unsupported,
}

impl SchedulerBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Launchd => "launchd",
            Self::SystemdUser => "systemd-user",
            Self::Crontab => "crontab",
            Self::WindowsTaskScheduler => "windows-task-scheduler",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Structured warning emitted by cron operations for both human and `--json` output.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CronWarning {
    pub code: &'static str,
    pub message: String,
}

impl CronWarning {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Whether OS dispatcher sync is permitted to re-enable a disabled user agent.
///
/// Explicit user actions (`add`, `resume`, `repair`) enable the agent;
/// background refreshes (self-update, timezone re-sync, pause/remove/update)
/// must not turn an agent back on after the user disabled it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatcherSyncMode {
    EnableAndSync,
    SyncWithoutEnable,
}

/// Summary of the OS scheduler sync action performed.
#[derive(Debug, Clone)]
pub struct DispatcherSyncOutcome {
    pub backend: SchedulerBackendKind,
    pub installed: bool,
    pub executable: PathBuf,
    pub warnings: Vec<CronWarning>,
}

/// Inspection status of the OS dispatcher entry (used by `lpm doctor` and `lpm cron repair`).
#[derive(Debug, Clone)]
pub struct DispatcherInspection {
    pub backend: SchedulerBackendKind,
    pub installed: bool,
    pub disabled: bool,
    pub desktop_session_unavailable: bool,
    pub registered_exe: Option<PathBuf>,
    #[allow(dead_code)]
    pub linger_disabled: bool,
}

/// Resolve a stable executable path for OS scheduler registration.
///
/// Prefers `$LPM_HOME/bin/lpm`, then an un-canonicalized `$PATH` entry (such as
/// `/opt/homebrew/bin/lpm` instead of `/opt/homebrew/Cellar/lpm/<ver>/bin/lpm`)
/// when it points to the same file as `current_exe()`, falling back to
/// `current_exe()`.
pub fn resolve_stable_exe(lpm_home: &Path) -> Result<PathBuf, LpmError> {
    resolve_stable_exe_with_hint(lpm_home, None)
}

pub fn resolve_stable_exe_with_hint(
    lpm_home: &Path,
    preferred: Option<&Path>,
) -> Result<PathBuf, LpmError> {
    if let Some(pref) = preferred
        && pref.is_file()
    {
        return Ok(pref.to_path_buf());
    }
    let current = strip_linux_deleted_suffix(std::env::current_exe().map_err(LpmError::Io)?);
    let current_canonical = std::fs::canonicalize(&current).unwrap_or_else(|_| current.clone());

    let exe_names: &[&str] = if cfg!(windows) {
        &["lpm.exe", "lpm-rs.exe"]
    } else {
        &["lpm", "lpm-rs"]
    };

    for name in exe_names {
        let candidate = lpm_home.join("bin").join(name);
        if same_executable(&candidate, &current_canonical) {
            return Ok(candidate);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in exe_names {
                let candidate = dir.join(name);
                if same_executable(&candidate, &current_canonical) {
                    return Ok(candidate);
                }
            }
        }
    }

    Ok(current)
}

/// On Linux, `/proc/self/exe` appends `" (deleted)"` after atomic rename during
/// `lpm self-update`. If the stripped path exists on disk, prefer that live binary.
fn strip_linux_deleted_suffix(path: PathBuf) -> PathBuf {
    if let Some(text) = path.to_str()
        && let Some(stripped) = text.strip_suffix(" (deleted)")
    {
        let candidate = PathBuf::from(stripped);
        if candidate.is_file() {
            return candidate;
        }
    }
    path
}

fn same_executable(candidate: &Path, current_canonical: &Path) -> bool {
    candidate.is_file()
        && std::fs::canonicalize(candidate).is_ok_and(|resolved| resolved == current_canonical)
}

/// Returns the macOS TCC-protected folder name if `path` resides under
/// `~/Documents`, `~/Desktop`, or `~/Downloads` (where background LaunchAgents
/// fail with `EPERM` unless folder consent has been granted).
pub fn macos_tcc_protected_folder(path: &Path) -> Option<&'static str> {
    let home = dirs::home_dir()?;
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    for (folder, label) in [
        ("Documents", "~/Documents"),
        ("Desktop", "~/Desktop"),
        ("Downloads", "~/Downloads"),
    ] {
        let protected = home.join(folder);
        let protected_canonical = std::fs::canonicalize(&protected).unwrap_or(protected);
        if canonical.starts_with(&protected_canonical) {
            return Some(label);
        }
    }
    None
}

/// Synchronize the single per-user OS dispatcher entry to match `hints`.
///
/// Honors `LPM_CRON_SKIP_OS_SYNC=1` for isolated unit/workflow test suites that
/// exercise registry/tick/runner behavior without mutating the host scheduler.
pub fn sync_os_dispatcher(
    lpm_home: &Path,
    hints: &WakeHints,
) -> Result<DispatcherSyncOutcome, LpmError> {
    sync_os_dispatcher_with_exe_and_mode(lpm_home, hints, None, DispatcherSyncMode::EnableAndSync)
}

pub fn sync_os_dispatcher_without_enable(
    lpm_home: &Path,
    hints: &WakeHints,
) -> Result<DispatcherSyncOutcome, LpmError> {
    sync_os_dispatcher_with_exe_and_mode(
        lpm_home,
        hints,
        None,
        DispatcherSyncMode::SyncWithoutEnable,
    )
}

pub fn sync_os_dispatcher_with_exe_and_mode(
    lpm_home: &Path,
    hints: &WakeHints,
    preferred_exe: Option<&Path>,
    mode: DispatcherSyncMode,
) -> Result<DispatcherSyncOutcome, LpmError> {
    let exe = resolve_stable_exe_with_hint(lpm_home, preferred_exe)?;
    if std::env::var_os("LPM_CRON_SKIP_OS_SYNC").is_some_and(|v| v == "1") {
        return Ok(DispatcherSyncOutcome {
            backend: detect_backend_kind(),
            installed: !matches!(hints, WakeHints::Empty),
            executable: exe,
            warnings: Vec::new(),
        });
    }

    sync_os_dispatcher_platform(lpm_home, &exe, hints, mode)
}

pub fn inspect_os_dispatcher(lpm_home: &Path) -> DispatcherInspection {
    inspect_os_dispatcher_platform(lpm_home)
}

pub fn detect_backend_kind() -> SchedulerBackendKind {
    #[cfg(target_os = "macos")]
    {
        SchedulerBackendKind::Launchd
    }
    #[cfg(target_os = "linux")]
    {
        if linux_systemd_user_available() {
            SchedulerBackendKind::SystemdUser
        } else {
            SchedulerBackendKind::Crontab
        }
    }
    #[cfg(windows)]
    {
        SchedulerBackendKind::WindowsTaskScheduler
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        SchedulerBackendKind::Unsupported
    }
}

// ---------------------------------------------------------------------------
// macOS (launchd)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn sync_os_dispatcher_platform(
    lpm_home: &Path,
    exe: &Path,
    hints: &WakeHints,
    mode: DispatcherSyncMode,
) -> Result<DispatcherSyncOutcome, LpmError> {
    let label = macos_cron_service_label(lpm_home);
    let plist_path = user_service::macos_launch_agent_path(&label)
        .map_err(user_service::UserServiceError::into_cron_error)?;
    let domain = user_service::macos_gui_domain();
    sync_macos_dispatcher_with_launchctl(
        Path::new("launchctl"),
        &domain,
        &label,
        &plist_path,
        lpm_home,
        exe,
        hints,
        mode,
    )
}

#[cfg(any(target_os = "macos", all(test, unix)))]
#[allow(clippy::too_many_arguments)]
fn sync_macos_dispatcher_with_launchctl(
    launchctl: &Path,
    domain: &str,
    label: &str,
    plist_path: &Path,
    lpm_home: &Path,
    exe: &Path,
    hints: &WakeHints,
    mode: DispatcherSyncMode,
) -> Result<DispatcherSyncOutcome, LpmError> {
    let target = format!("{domain}/{label}");

    if matches!(hints, WakeHints::Empty) {
        if plist_path.exists() || user_service::macos_service_loaded(launchctl, &target) {
            user_service::uninstall_macos_user_agent(launchctl, &target)
                .map_err(user_service::UserServiceError::into_cron_error)?;
            if plist_path.exists() {
                std::fs::remove_file(plist_path).map_err(LpmError::Io)?;
            }
        }
        return Ok(DispatcherSyncOutcome {
            backend: SchedulerBackendKind::Launchd,
            installed: false,
            executable: exe.to_path_buf(),
            warnings: Vec::new(),
        });
    }

    // Verify the Aqua GUI session domain exists BEFORE writing any plist so
    // headless SSH attempts fail cleanly without leaving stray LaunchAgents.
    let domain_available = user_service::macos_gui_domain_available(launchctl, domain)
        .map_err(user_service::UserServiceError::into_cron_error)?;
    if !domain_available {
        return Err(LpmError::Cron {
            code: "cron.desktop_session_required",
            message: format!(
                "macOS launchd GUI session `{domain}` is unavailable (for example over headless SSH); run `lpm cron` from a desktop login session, or pass `--paused` to register without loading launchd"
            ),
        });
    }

    // Background refreshes must not switch a user-disabled LaunchAgent back on.
    if mode == DispatcherSyncMode::SyncWithoutEnable
        && user_service::macos_service_disabled(launchctl, domain, label)
    {
        return Ok(DispatcherSyncOutcome {
            backend: SchedulerBackendKind::Launchd,
            installed: false,
            executable: exe.to_path_buf(),
            warnings: vec![CronWarning::new(
                "cron.dispatcher_disabled",
                format!(
                    "launchd agent `{label}` is disabled; run `lpm cron repair` to re-enable it"
                ),
            )],
        });
    }

    let previous_plist = std::fs::read(plist_path).ok();
    let restore_plist = || {
        if let Some(ref previous) = previous_plist {
            let _ = std::fs::write(plist_path, previous);
        } else if plist_path.exists() {
            let _ = std::fs::remove_file(plist_path);
        }
    };

    if let Some(parent) = plist_path.parent() {
        std::fs::create_dir_all(parent).map_err(LpmError::Io)?;
    }
    let cron_dir = lpm_home.join("cron");
    lpm_cron::ensure_private_directory(&cron_dir).map_err(cron_err_to_lpm)?;
    let stdout_log = cron_dir.join("dispatcher.out.log");
    let stderr_log = cron_dir.join("dispatcher.err.log");

    let plist = render_macos_cron_plist(label, exe, lpm_home, &stdout_log, &stderr_log, hints);
    std::fs::write(plist_path, plist).map_err(LpmError::Io)?;

    if mode == DispatcherSyncMode::EnableAndSync
        && let Err(error) =
            user_service::run_checked(Command::new(launchctl).args(["enable", &target]))
    {
        restore_plist();
        return Err(error.into_cron_error());
    }

    if let Err(error) =
        user_service::run_macos_bootout(Command::new(launchctl).args(["bootout", &target]))
    {
        restore_plist();
        return Err(error.into_cron_error());
    }

    if let Err(error) = user_service::run_checked(
        Command::new(launchctl)
            .arg("bootstrap")
            .arg(domain)
            .arg(plist_path),
    ) {
        restore_plist();
        if previous_plist.is_some() {
            let _ = user_service::run_checked(
                Command::new(launchctl)
                    .arg("bootstrap")
                    .arg(domain)
                    .arg(plist_path),
            );
        }
        let cron_err = error.into_cron_error();
        let sanitized = cron_err
            .to_string()
            .replace("Try re-running the command as root for richer errors.", "")
            .trim()
            .to_string();
        return Err(LpmError::Cron {
            code: "cron.backend_unavailable",
            message: if mode == DispatcherSyncMode::SyncWithoutEnable {
                format!(
                    "{sanitized} (run `lpm cron repair` to re-enable and reload the launchd agent)"
                )
            } else {
                sanitized
            },
        });
    }

    Ok(DispatcherSyncOutcome {
        backend: SchedulerBackendKind::Launchd,
        installed: true,
        executable: exe.to_path_buf(),
        warnings: Vec::new(),
    })
}

#[cfg(target_os = "macos")]
fn inspect_os_dispatcher_platform(lpm_home: &Path) -> DispatcherInspection {
    let label = macos_cron_service_label(lpm_home);
    let Ok(plist_path) = user_service::macos_launch_agent_path(&label) else {
        return DispatcherInspection {
            backend: SchedulerBackendKind::Launchd,
            installed: false,
            disabled: false,
            desktop_session_unavailable: false,
            registered_exe: None,
            linger_disabled: false,
        };
    };
    let domain = user_service::macos_gui_domain();
    inspect_macos_dispatcher_with_launchctl(Path::new("launchctl"), &domain, &label, &plist_path)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn inspect_macos_dispatcher_with_launchctl(
    launchctl: &Path,
    domain: &str,
    label: &str,
    plist_path: &Path,
) -> DispatcherInspection {
    let target = format!("{domain}/{label}");
    let installed = user_service::macos_service_loaded(launchctl, &target);
    let desktop_session_unavailable = !installed
        && user_service::macos_gui_domain_available(launchctl, domain).is_ok_and(|avail| !avail);
    let disabled = !installed
        && !desktop_session_unavailable
        && user_service::macos_service_disabled(launchctl, domain, label);
    let registered_exe = std::fs::read_to_string(plist_path)
        .ok()
        .and_then(|content| parse_macos_plist_first_arg(&content));
    DispatcherInspection {
        backend: SchedulerBackendKind::Launchd,
        installed,
        disabled,
        desktop_session_unavailable,
        registered_exe,
        linger_disabled: false,
    }
}

#[cfg(any(test, target_os = "macos"))]
pub fn render_macos_cron_plist(
    label: &str,
    exe: &Path,
    lpm_home: &Path,
    stdout_log: &Path,
    stderr_log: &Path,
    hints: &WakeHints,
) -> String {
    let schedule_xml = match hints {
        WakeHints::Empty | WakeHints::EveryMinute => {
            "  <key>StartInterval</key>\n  <integer>60</integer>\n".to_string()
        }
        WakeHints::HourlyMinutes(minutes) => {
            let mut body = String::from("  <key>StartCalendarInterval</key>\n  <array>\n");
            for &m in minutes {
                body.push_str(&format!(
                    "    <dict>\n      <key>Minute</key>\n      <integer>{m}</integer>\n    </dict>\n"
                ));
            }
            body.push_str("  </array>\n");
            body
        }
        WakeHints::DailyPairs(pairs) => {
            let mut body = String::from("  <key>StartCalendarInterval</key>\n  <array>\n");
            for &(h, m) in pairs {
                body.push_str(&format!(
                    "    <dict>\n      <key>Hour</key>\n      <integer>{h}</integer>\n      <key>Minute</key>\n      <integer>{m}</integer>\n    </dict>\n"
                ));
            }
            body.push_str("  </array>\n");
            body
        }
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>internal-cron-tick</string>
    <string>--home</string>
    <string>{lpm_home}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>LPM_HOME</key>
    <string>{lpm_home}</string>
  </dict>
{schedule_xml}  <key>RunAtLoad</key>
  <true/>
  <key>AbandonProcessGroup</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{stdout_log}</string>
  <key>StandardErrorPath</key>
  <string>{stderr_log}</string>
</dict>
</plist>
"#,
        label = user_service::xml_escape(label),
        exe = user_service::xml_escape(&exe.display().to_string()),
        lpm_home = user_service::xml_escape(&lpm_home.display().to_string()),
        stdout_log = user_service::xml_escape(&stdout_log.display().to_string()),
        stderr_log = user_service::xml_escape(&stderr_log.display().to_string()),
    )
}

#[cfg(any(test, target_os = "macos"))]
fn parse_macos_plist_first_arg(plist: &str) -> Option<PathBuf> {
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

// ---------------------------------------------------------------------------
// Linux (systemd --user primary + crontab fallback)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn linux_systemd_user_available() -> bool {
    Command::new("systemctl")
        .args(["--user", "show-environment"])
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|out| out.status.success())
}

#[cfg(target_os = "linux")]
fn detect_linux_linger_disabled() -> bool {
    let Ok(user) = std::env::var("USER") else {
        return false;
    };
    let Ok(output) = Command::new("loginctl")
        .args(["show-user", &user, "-p", "Linger", "--value"])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "no"
}

#[cfg(target_os = "linux")]
fn sync_os_dispatcher_platform(
    lpm_home: &Path,
    exe: &Path,
    hints: &WakeHints,
    _mode: DispatcherSyncMode,
) -> Result<DispatcherSyncOutcome, LpmError> {
    if linux_systemd_user_available() {
        sync_linux_systemd(lpm_home, exe, hints)
    } else {
        sync_linux_crontab(lpm_home, exe, hints)
    }
}

#[cfg(target_os = "linux")]
fn cleanup_linux_crontab_artifacts(lpm_home: &Path) {
    let (begin, end) = linux_crontab_markers(lpm_home);
    if let Ok(existing) = read_user_crontab()
        && existing.contains(&begin)
        && let Ok(updated) = replace_crontab_block(&existing, &begin, &end, None)
        && updated != existing
    {
        let _ = write_user_crontab(&updated);
    }
    let launcher_path = lpm_home.join("cron").join("tick-launcher.sh");
    if launcher_path.exists() {
        let _ = std::fs::remove_file(&launcher_path);
    }
}

#[cfg(target_os = "linux")]
fn cleanup_linux_systemd_artifacts(lpm_home: &Path) {
    let unit_base = linux_cron_unit_base(lpm_home);
    let timer_name = format!("{unit_base}.timer");
    let service_name = format!("{unit_base}.service");
    if linux_systemd_user_available() {
        let _ = user_service::uninstall_linux_user_unit(Path::new("systemctl"), &timer_name);
    }
    if let Ok(unit_dir) = user_service::linux_systemd_user_dir() {
        let timer_path = unit_dir.join(&timer_name);
        let service_path = unit_dir.join(&service_name);
        if timer_path.exists() {
            let _ = std::fs::remove_file(&timer_path);
        }
        if service_path.exists() {
            let _ = std::fs::remove_file(&service_path);
        }
    }
    if linux_systemd_user_available() {
        let _ =
            user_service::run_checked(Command::new("systemctl").args(["--user", "daemon-reload"]));
    }
}

#[cfg(target_os = "linux")]
fn sync_linux_systemd(
    lpm_home: &Path,
    exe: &Path,
    hints: &WakeHints,
) -> Result<DispatcherSyncOutcome, LpmError> {
    let unit_dir = user_service::linux_systemd_user_dir()
        .map_err(user_service::UserServiceError::into_cron_error)?;
    let unit_base = linux_cron_unit_base(lpm_home);
    let service_name = format!("{unit_base}.service");
    let timer_name = format!("{unit_base}.timer");
    let service_path = unit_dir.join(&service_name);
    let timer_path = unit_dir.join(&timer_name);

    // Ensure no stale crontab fallback remains when systemd --user is active.
    cleanup_linux_crontab_artifacts(lpm_home);

    if matches!(hints, WakeHints::Empty) {
        cleanup_linux_systemd_artifacts(lpm_home);
        return Ok(DispatcherSyncOutcome {
            backend: SchedulerBackendKind::SystemdUser,
            installed: false,
            executable: exe.to_path_buf(),
            warnings: Vec::new(),
        });
    }

    std::fs::create_dir_all(&unit_dir).map_err(LpmError::Io)?;
    let cron_dir = lpm_home.join("cron");
    lpm_cron::ensure_private_directory(&cron_dir).map_err(cron_err_to_lpm)?;
    let stdout_log = cron_dir.join("dispatcher.out.log");
    let stderr_log = cron_dir.join("dispatcher.err.log");

    std::fs::write(
        &service_path,
        render_linux_cron_service(exe, lpm_home, &stdout_log, &stderr_log),
    )
    .map_err(LpmError::Io)?;
    std::fs::write(&timer_path, render_linux_cron_timer(&unit_base, hints))
        .map_err(LpmError::Io)?;

    user_service::install_linux_user_unit(Path::new("systemctl"), &timer_name)
        .map_err(user_service::UserServiceError::into_cron_error)?;

    let mut warnings = Vec::new();
    if detect_linux_linger_disabled() {
        let user = std::env::var("USER").unwrap_or_else(|_| "$USER".to_string());
        warnings.push(CronWarning::new(
            "cron.linux_linger_disabled",
            format!(
                "systemd user lingering is disabled; scheduled jobs stop when you log out. Enable it with: `loginctl enable-linger {user}`"
            ),
        ));
    }

    Ok(DispatcherSyncOutcome {
        backend: SchedulerBackendKind::SystemdUser,
        installed: true,
        executable: exe.to_path_buf(),
        warnings,
    })
}

#[cfg(target_os = "linux")]
fn sync_linux_crontab(
    lpm_home: &Path,
    exe: &Path,
    hints: &WakeHints,
) -> Result<DispatcherSyncOutcome, LpmError> {
    let existing = read_user_crontab()?;
    let cron_dir = lpm_home.join("cron");
    let launcher_path = cron_dir.join("tick-launcher.sh");
    let (begin_marker, end_marker) = linux_crontab_markers(lpm_home);

    // Remove any stale systemd unit files from a prior desktop session.
    cleanup_linux_systemd_artifacts(lpm_home);

    if matches!(hints, WakeHints::Empty) {
        let updated = replace_crontab_block(&existing, &begin_marker, &end_marker, None)?;
        if updated != existing {
            write_user_crontab(&updated)?;
        }
        if launcher_path.exists() {
            let _ = std::fs::remove_file(&launcher_path);
        }
        return Ok(DispatcherSyncOutcome {
            backend: SchedulerBackendKind::Crontab,
            installed: false,
            executable: exe.to_path_buf(),
            warnings: Vec::new(),
        });
    }

    lpm_cron::ensure_private_directory(&cron_dir).map_err(cron_err_to_lpm)?;
    let stdout_log = cron_dir.join("dispatcher.out.log");
    let stderr_log = cron_dir.join("dispatcher.err.log");
    let launcher_script = render_crontab_launcher(exe, lpm_home, &stdout_log, &stderr_log);
    user_service::write_unix_launcher_script(&launcher_path, &launcher_script)
        .map_err(user_service::UserServiceError::into_cron_error)?;

    let block = render_crontab_block(&launcher_path, &begin_marker, &end_marker, hints);
    let updated = replace_crontab_block(&existing, &begin_marker, &end_marker, Some(&block))?;
    write_user_crontab(&updated)?;

    Ok(DispatcherSyncOutcome {
        backend: SchedulerBackendKind::Crontab,
        installed: true,
        executable: exe.to_path_buf(),
        warnings: vec![CronWarning::new(
            "cron.linux_crontab_fallback",
            "systemd --user is unavailable; registered jobs in user crontab fallback",
        )],
    })
}

#[cfg(target_os = "linux")]
fn read_user_crontab() -> Result<String, LpmError> {
    let output = Command::new("crontab")
        .arg("-l")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| LpmError::Cron {
            code: "cron.backend_unavailable",
            message: format!("neither systemd --user nor `crontab` is available: {error}"),
        })?;
    if output.status.success() {
        return String::from_utf8(output.stdout).map_err(|_| LpmError::Cron {
            code: "cron.backend_unavailable",
            message: "existing user crontab is not valid UTF-8; refusing to rewrite it".into(),
        });
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.to_ascii_lowercase().contains("no crontab for") {
        return Ok(String::new());
    }
    Err(LpmError::Cron {
        code: "cron.backend_unavailable",
        message: format!("`crontab -l` failed: {}", stderr.trim()),
    })
}

#[cfg(target_os = "linux")]
fn write_user_crontab(content: &str) -> Result<(), LpmError> {
    use std::io::Write;
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| LpmError::Cron {
            code: "cron.backend_unavailable",
            message: format!("failed to invoke `crontab -`: {error}"),
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content.as_bytes()).map_err(LpmError::Io)?;
    }
    let output = child.wait_with_output().map_err(LpmError::Io)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(LpmError::Cron {
            code: "cron.backend_unavailable",
            message: format!(
                "`crontab -` failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        })
    }
}

#[cfg(target_os = "linux")]
fn inspect_os_dispatcher_platform(lpm_home: &Path) -> DispatcherInspection {
    if linux_systemd_user_available() {
        let unit_base = linux_cron_unit_base(lpm_home);
        let timer_path = user_service::linux_systemd_user_dir()
            .ok()
            .map(|dir| dir.join(format!("{unit_base}.timer")));
        let service_path = user_service::linux_systemd_user_dir()
            .ok()
            .map(|dir| dir.join(format!("{unit_base}.service")));
        let installed = timer_path.as_ref().is_some_and(|p| p.exists())
            && service_path.as_ref().is_some_and(|p| p.exists());
        let registered_exe = service_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|content| parse_systemd_exec_start_exe(&content));
        DispatcherInspection {
            backend: SchedulerBackendKind::SystemdUser,
            installed,
            disabled: false,
            desktop_session_unavailable: false,
            registered_exe,
            linger_disabled: detect_linux_linger_disabled(),
        }
    } else {
        let (begin_marker, _) = linux_crontab_markers(lpm_home);
        let crontab = read_user_crontab().unwrap_or_default();
        let installed = crontab.contains(&begin_marker);
        let launcher_path = lpm_home.join("cron").join("tick-launcher.sh");
        let registered_exe = std::fs::read_to_string(&launcher_path)
            .ok()
            .and_then(|content| parse_launcher_exec_exe(&content));
        DispatcherInspection {
            backend: SchedulerBackendKind::Crontab,
            installed,
            disabled: false,
            desktop_session_unavailable: false,
            registered_exe,
            linger_disabled: false,
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
pub fn render_linux_cron_service(
    exe: &Path,
    lpm_home: &Path,
    stdout_log: &Path,
    stderr_log: &Path,
) -> String {
    let args = vec![
        "internal-cron-tick".to_string(),
        "--home".to_string(),
        lpm_home.display().to_string(),
    ];
    format!(
        r#"[Unit]
Description=LPM scheduled cron dispatcher

[Service]
Type=oneshot
KillMode=process
Environment=LPM_HOME={lpm_home}
ExecStart={exec_start}
StandardOutput=append:{stdout_log}
StandardError=append:{stderr_log}
"#,
        lpm_home = user_service::systemd_quote(&lpm_home.display().to_string()),
        exec_start = user_service::systemd_command(exe, &args),
        stdout_log = user_service::systemd_path_value(stdout_log),
        stderr_log = user_service::systemd_path_value(stderr_log),
    )
}

#[cfg(any(test, target_os = "linux"))]
pub fn render_linux_cron_timer(unit_base: &str, hints: &WakeHints) -> String {
    let mut calendars = String::new();
    match hints {
        WakeHints::Empty | WakeHints::EveryMinute => {
            calendars.push_str("OnCalendar=*-*-* *:*:00\n");
        }
        WakeHints::HourlyMinutes(minutes) => {
            for &m in minutes {
                calendars.push_str(&format!("OnCalendar=*-*-* *:{m:02}:00\n"));
            }
        }
        WakeHints::DailyPairs(pairs) => {
            for &(h, m) in pairs {
                calendars.push_str(&format!("OnCalendar=*-*-* {h:02}:{m:02}:00\n"));
            }
        }
    }
    format!(
        r#"[Unit]
Description=LPM scheduled cron timer

[Timer]
{calendars}Persistent=true
AccuracySec=5s
Unit={unit_base}.service

[Install]
WantedBy=timers.target
"#
    )
}

/// Render the `0700` launcher invoked by the Linux `crontab` fallback.
/// Never emits `MAILTO=` in the crontab itself; output is redirected here so
/// the user's other crontab lines keep their own mail configuration intact.
#[cfg(any(test, target_os = "linux"))]
pub fn render_crontab_launcher(
    exe: &Path,
    lpm_home: &Path,
    stdout_log: &Path,
    stderr_log: &Path,
) -> String {
    let exe_s = exe.display().to_string();
    let home_s = lpm_home.display().to_string();
    let out_s = stdout_log.display().to_string();
    let err_s = stderr_log.display().to_string();
    let exe_q = shlex::try_quote(&exe_s).unwrap_or_default();
    let home_q = shlex::try_quote(&home_s).unwrap_or_default();
    let out_q = shlex::try_quote(&out_s).unwrap_or_default();
    let err_q = shlex::try_quote(&err_s).unwrap_or_default();
    format!(
        "#!/bin/sh\nexport LPM_HOME={home_q}\nexec {exe_q} internal-cron-tick --home {home_q} >>{out_q} 2>>{err_q}\n"
    )
}

#[cfg(any(test, target_os = "linux"))]
pub fn render_crontab_block(
    launcher_path: &Path,
    begin_marker: &str,
    end_marker: &str,
    hints: &WakeHints,
) -> String {
    let launcher_s = launcher_path.display().to_string();
    let launcher_q = shlex::try_quote(&launcher_s).unwrap_or_default();
    let mut lines = Vec::new();
    lines.push(begin_marker.to_string());
    lines.push(format!("@reboot {launcher_q}"));
    match hints {
        WakeHints::Empty | WakeHints::EveryMinute => {
            lines.push(format!("* * * * * {launcher_q}"));
        }
        WakeHints::HourlyMinutes(minutes) => {
            let mins = minutes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",");
            lines.push(format!("{mins} * * * * {launcher_q}"));
        }
        WakeHints::DailyPairs(pairs) => {
            for &(h, m) in pairs {
                lines.push(format!("{m} {h} * * * {launcher_q}"));
            }
        }
    }
    lines.push(end_marker.to_string());
    lines.join("\n")
}

/// Replace (or remove when `new_block` is `None`) the LPM managed block in a
/// user's crontab while preserving every other line byte-for-byte. Refuses to
/// strip an unmatched begin marker so user entries can never be deleted.
#[cfg(any(test, target_os = "linux"))]
pub fn replace_crontab_block(
    existing: &str,
    begin_marker: &str,
    end_marker: &str,
    new_block: Option<&str>,
) -> Result<String, LpmError> {
    let mut kept = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        if line.trim() == begin_marker {
            if in_block {
                return Err(LpmError::Cron {
                    code: "cron.backend_unavailable",
                    message:
                        "crontab contains nested LPM cron markers; fix `crontab -e` before retrying"
                            .into(),
                });
            }
            in_block = true;
            continue;
        }
        if in_block {
            if line.trim() == end_marker {
                in_block = false;
            }
            continue;
        }
        kept.push(line);
    }

    if in_block {
        return Err(LpmError::Cron {
            code: "cron.backend_unavailable",
            message: format!(
                "crontab contains `{begin_marker}` without matching `{end_marker}`; refusing to rewrite user entries"
            ),
        });
    }

    let mut result = kept.join("\n");
    if let Some(block) = new_block {
        if !result.is_empty() && !result.ends_with('\n') {
            result.push('\n');
        }
        result.push_str(block);
    }
    if !result.is_empty() && !result.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn parse_systemd_exec_start_exe(unit: &str) -> Option<PathBuf> {
    let line = unit.lines().find(|l| l.starts_with("ExecStart="))?;
    let rest = line.strip_prefix("ExecStart=")?.trim();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        return Some(PathBuf::from(stripped[..end].replace("\\\\", "\\")));
    }
    rest.split_whitespace().next().map(PathBuf::from)
}

#[cfg(target_os = "linux")]
fn parse_launcher_exec_exe(script: &str) -> Option<PathBuf> {
    let line = script.lines().find(|l| l.starts_with("exec "))?;
    let rest = line.strip_prefix("exec ")?;
    let tokens = shlex::split(rest)?;
    tokens.first().map(PathBuf::from)
}

// ---------------------------------------------------------------------------
// Windows (Task Scheduler XML, SID-scoped, no admin)
// ---------------------------------------------------------------------------

#[cfg(any(test, windows))]
pub fn windows_cron_task_name(user_sid: &str, lpm_home: &Path) -> String {
    match home_dispatcher_suffix(lpm_home) {
        None => format!(r"\LPM Cron ({user_sid})"),
        Some(suffix) => format!(r"\LPM Cron ({user_sid}-{suffix})"),
    }
}

#[cfg(windows)]
fn sync_os_dispatcher_platform(
    lpm_home: &Path,
    exe: &Path,
    hints: &WakeHints,
    _mode: DispatcherSyncMode,
) -> Result<DispatcherSyncOutcome, LpmError> {
    if lpm_cli_approval::privilege::is_elevated_over_a_limited_token() {
        return Err(LpmError::Cron {
            code: "cron.backend_unavailable",
            message: "run `lpm cron` from a normal (non-administrator) terminal so the Task Scheduler entry runs with your user token".into(),
        });
    }
    let user_sid = user_service::windows_user_sid()
        .map_err(user_service::UserServiceError::into_cron_error)?;
    let schtasks = Path::new("schtasks");
    let task_name = windows_cron_task_name(&user_sid, lpm_home);

    if matches!(hints, WakeHints::Empty) {
        user_service::uninstall_windows_user_task(schtasks, &task_name)
            .map_err(user_service::UserServiceError::into_cron_error)?;
        return Ok(DispatcherSyncOutcome {
            backend: SchedulerBackendKind::WindowsTaskScheduler,
            installed: false,
            executable: exe.to_path_buf(),
            warnings: Vec::new(),
        });
    }

    let exe = user_service::windows_plain_path(exe, "schedule cron jobs")
        .map_err(user_service::UserServiceError::into_cron_error)?;
    let plain_home = user_service::windows_plain_path(lpm_home, "schedule cron jobs")
        .map_err(user_service::UserServiceError::into_cron_error)?;
    let system_dir =
        lpm_common::platform::windows_system_directory().map_err(|error| LpmError::Cron {
            code: "cron.backend_unavailable",
            message: format!("couldn't locate Windows system directory: {error}"),
        })?;

    let cron_dir = lpm_home.join("cron");
    lpm_cron::ensure_private_directory(&cron_dir).map_err(cron_err_to_lpm)?;
    let xml_path = cron_dir.join("cron-task.xml");
    let xml = render_windows_cron_task_xml(&exe, &plain_home, &user_sid, &system_dir, hints);
    user_service::write_windows_task_xml(&xml_path, &xml)
        .map_err(user_service::UserServiceError::into_cron_error)?;

    let create = user_service::run_checked(
        Command::new(schtasks)
            .arg("/Create")
            .arg("/TN")
            .arg(&task_name)
            .arg("/XML")
            .arg(&xml_path)
            .arg("/F"),
    )
    .map_err(user_service::UserServiceError::into_cron_error);
    let _ = std::fs::remove_file(&xml_path);
    create?;

    Ok(DispatcherSyncOutcome {
        backend: SchedulerBackendKind::WindowsTaskScheduler,
        installed: true,
        executable: exe,
        warnings: Vec::new(),
    })
}

#[cfg(windows)]
fn inspect_os_dispatcher_platform(lpm_home: &Path) -> DispatcherInspection {
    let Ok(user_sid) = user_service::windows_user_sid() else {
        return DispatcherInspection {
            backend: SchedulerBackendKind::WindowsTaskScheduler,
            installed: false,
            disabled: false,
            desktop_session_unavailable: false,
            registered_exe: None,
            linger_disabled: false,
        };
    };
    let task_name = windows_cron_task_name(&user_sid, lpm_home);
    let schtasks = Path::new("schtasks");
    let installed = user_service::windows_user_task_exists(schtasks, &task_name).unwrap_or(false);
    let registered_exe = if installed {
        user_service::run_checked_output(
            Command::new(schtasks).args(["/Query", "/XML", "/TN", &task_name]),
        )
        .ok()
        .and_then(|out| parse_windows_cron_task_exe(&out.stdout))
    } else {
        None
    };
    DispatcherInspection {
        backend: SchedulerBackendKind::WindowsTaskScheduler,
        installed,
        disabled: false,
        desktop_session_unavailable: false,
        registered_exe,
        linger_disabled: false,
    }
}

/// Render the UTF-16 Windows Task Scheduler XML for the single per-user cron
/// dispatcher. Always emits <= 48 triggers (1 `LogonTrigger` for catch-up plus
/// at most 47 calendar triggers, falling back to a single repeating `PT1M`
/// trigger when more wake times are needed).
#[cfg(any(test, windows))]
pub fn render_windows_cron_task_xml(
    exe: &Path,
    lpm_home: &Path,
    user_sid: &str,
    system_dir: &Path,
    hints: &WakeHints,
) -> String {
    let escape = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };

    let command = vec![
        exe.display().to_string(),
        "internal-cron-tick".to_string(),
        "--home".to_string(),
        lpm_home.display().to_string(),
    ];
    let arguments = format!(
        "--headless {}",
        user_service::quote_windows_command(&command)
    );

    let mut triggers = format!(
        "    <LogonTrigger>\r\n\
         \x20     <Enabled>true</Enabled>\r\n\
         \x20     <UserId>{user}</UserId>\r\n\
         \x20   </LogonTrigger>\r\n",
        user = escape(user_sid),
    );

    match hints {
        // Reserve 1 slot for LogonTrigger so total triggers never exceed Windows' 48-trigger cap.
        WakeHints::DailyPairs(pairs) if pairs.len() <= 47 => {
            for &(h, m) in pairs {
                triggers.push_str(&format!(
                    "    <CalendarTrigger>\r\n\
                     \x20     <StartBoundary>2026-01-01T{h:02}:{m:02}:00</StartBoundary>\r\n\
                     \x20     <Enabled>true</Enabled>\r\n\
                     \x20     <ScheduleByDay>\r\n\
                     \x20       <DaysInterval>1</DaysInterval>\r\n\
                     \x20     </ScheduleByDay>\r\n\
                     \x20   </CalendarTrigger>\r\n"
                ));
            }
        }
        WakeHints::HourlyMinutes(minutes) if minutes.len() <= 47 => {
            for &m in minutes {
                triggers.push_str(&format!(
                    "    <CalendarTrigger>\r\n\
                     \x20     <Repetition>\r\n\
                     \x20       <Interval>PT1H</Interval>\r\n\
                     \x20       <Duration>P1D</Duration>\r\n\
                     \x20       <StopAtDurationEnd>false</StopAtDurationEnd>\r\n\
                     \x20     </Repetition>\r\n\
                     \x20     <StartBoundary>2026-01-01T00:{m:02}:00</StartBoundary>\r\n\
                     \x20     <Enabled>true</Enabled>\r\n\
                     \x20     <ScheduleByDay>\r\n\
                     \x20       <DaysInterval>1</DaysInterval>\r\n\
                     \x20     </ScheduleByDay>\r\n\
                     \x20   </CalendarTrigger>\r\n"
                ));
            }
        }
        _ => {
            triggers.push_str(
                "    <TimeTrigger>\r\n\
                 \x20     <Repetition>\r\n\
                 \x20       <Interval>PT1M</Interval>\r\n\
                 \x20       <StopAtDurationEnd>false</StopAtDurationEnd>\r\n\
                 \x20     </Repetition>\r\n\
                 \x20     <StartBoundary>2026-01-01T00:00:00</StartBoundary>\r\n\
                 \x20     <Enabled>true</Enabled>\r\n\
                 \x20   </TimeTrigger>\r\n",
            );
        }
    }

    let documentation = lpm_home.to_str().map_or_else(String::new, |home| {
        format!(
            "    <Documentation>{}{}</Documentation>\r\n",
            user_service::WINDOWS_TASK_HOME_LABEL,
            hex::encode(home)
        )
    });

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         \x20 <RegistrationInfo>\r\n\
         \x20   <Description>Dispatches scheduled LPM cron jobs for this user.</Description>\r\n\
         {documentation}\
         \x20 </RegistrationInfo>\r\n\
         \x20 <Triggers>\r\n\
         {triggers}\
         \x20 </Triggers>\r\n\
         \x20 <Principals>\r\n\
         \x20   <Principal id=\"Author\">\r\n\
         \x20     <UserId>{user}</UserId>\r\n\
         \x20     <LogonType>InteractiveToken</LogonType>\r\n\
         \x20     <RunLevel>LeastPrivilege</RunLevel>\r\n\
         \x20   </Principal>\r\n\
         \x20 </Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <StartWhenAvailable>true</StartWhenAvailable>\r\n\
         \x20   <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>\r\n\
         \x20   <Priority>5</Priority>\r\n\
         \x20   <Enabled>true</Enabled>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\">\r\n\
         \x20   <Exec>\r\n\
         \x20     <Command>{conhost}</Command>\r\n\
         \x20     <Arguments>{arguments}</Arguments>\r\n\
         \x20   </Exec>\r\n\
         \x20 </Actions>\r\n\
         </Task>\r\n",
        user = escape(user_sid),
        conhost = escape(&system_dir.join("conhost.exe").display().to_string()),
        arguments = escape(&arguments),
    )
}

#[cfg(any(test, windows))]
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows_cron_task_exe(definition: &[u8]) -> Option<PathBuf> {
    let text = user_service::windows_task_definition_text(definition);
    let args = user_service::windows_task_element_text(&text, "Arguments")?;
    let after_headless = args.trim().strip_prefix("--headless")?.trim();
    if let Some(rest) = after_headless.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(PathBuf::from(&rest[..end]));
    }
    after_headless.split_whitespace().next().map(PathBuf::from)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn sync_os_dispatcher_platform(
    _lpm_home: &Path,
    _exe: &Path,
    _hints: &WakeHints,
    _mode: DispatcherSyncMode,
) -> Result<DispatcherSyncOutcome, LpmError> {
    Err(LpmError::Cron {
        code: "cron.backend_unavailable",
        message: "OS cron scheduling is not supported on this platform".into(),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn inspect_os_dispatcher_platform(_lpm_home: &Path) -> DispatcherInspection {
    DispatcherInspection {
        backend: SchedulerBackendKind::Unsupported,
        installed: false,
        disabled: false,
        desktop_session_unavailable: false,
        registered_exe: None,
        linger_disabled: false,
    }
}

pub fn cron_err_to_lpm(error: lpm_cron::CronError) -> LpmError {
    let code = error.code();
    LpmError::Cron {
        code,
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_plist_escapes_hostile_paths_and_sets_abandon_process_group() {
        let plist = render_macos_cron_plist(
            CRON_SERVICE_LABEL,
            Path::new("/opt/R&D <bin>/lpm"),
            Path::new("/Users/a'b/.lpm"),
            Path::new("/Users/a'b/.lpm/cron/out.log"),
            Path::new("/Users/a'b/.lpm/cron/err.log"),
            &WakeHints::DailyPairs(vec![(2, 30), (9, 0)]),
        );
        assert!(plist.contains("<string>/opt/R&amp;D &lt;bin&gt;/lpm</string>"));
        assert!(plist.contains("<key>AbandonProcessGroup</key>\n  <true/>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(!plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<key>Hour</key>\n      <integer>2</integer>"));
        assert!(plist.contains("<key>Minute</key>\n      <integer>30</integer>"));
        assert_eq!(
            parse_macos_plist_first_arg(&plist),
            Some(PathBuf::from("/opt/R&D <bin>/lpm"))
        );
    }

    #[test]
    fn linux_systemd_service_and_timer_use_oneshot_killmode_process_and_persistent() {
        let service = render_linux_cron_service(
            Path::new("/usr/local/bin/lpm"),
            Path::new("/home/alice/.lpm"),
            Path::new("/home/alice/.lpm/cron/dispatcher.out.log"),
            Path::new("/home/alice/.lpm/cron/dispatcher.err.log"),
        );
        assert!(service.contains("Type=oneshot"));
        assert!(service.contains("KillMode=process"));
        assert!(service.contains("internal-cron-tick"));

        let timer =
            render_linux_cron_timer(LINUX_CRON_UNIT_BASE, &WakeHints::HourlyMinutes(vec![0, 30]));
        assert!(timer.contains("OnCalendar=*-*-* *:00:00"));
        assert!(timer.contains("OnCalendar=*-*-* *:30:00"));
        assert!(timer.contains("Persistent=true"));
    }

    #[test]
    fn linux_crontab_block_preserves_existing_user_entries_and_never_emits_mailto() {
        let existing = "MAILTO=ops@example.com\n0 4 * * * /usr/local/bin/backup.sh\n";
        let block = render_crontab_block(
            Path::new("/home/alice/.lpm/cron/tick-launcher.sh"),
            CRONTAB_BEGIN_MARKER,
            CRONTAB_END_MARKER,
            &WakeHints::DailyPairs(vec![(2, 30)]),
        );
        assert!(!block.contains("MAILTO="));
        let merged = replace_crontab_block(
            existing,
            CRONTAB_BEGIN_MARKER,
            CRONTAB_END_MARKER,
            Some(&block),
        )
        .unwrap();
        assert!(merged.contains("MAILTO=ops@example.com"));
        assert!(merged.contains("0 4 * * * /usr/local/bin/backup.sh"));
        assert!(merged.contains("30 2 * * * /home/alice/.lpm/cron/tick-launcher.sh"));
        assert!(merged.contains("@reboot /home/alice/.lpm/cron/tick-launcher.sh"));

        let launcher = render_crontab_launcher(
            Path::new("/usr/local/bin/lpm"),
            Path::new("/home/alice/.lpm"),
            Path::new("/home/alice/.lpm/cron/out.log"),
            Path::new("/home/alice/.lpm/cron/err.log"),
        );
        assert!(launcher.contains("internal-cron-tick"));
        assert!(launcher.contains("export LPM_HOME=/home/alice/.lpm"));

        let removed =
            replace_crontab_block(&merged, CRONTAB_BEGIN_MARKER, CRONTAB_END_MARKER, None).unwrap();
        assert_eq!(removed, existing);

        // Unmatched begin marker must fail closed instead of deleting trailing user lines.
        let malformed = format!("{CRONTAB_BEGIN_MARKER}\n0 4 * * * /usr/local/bin/keep-me.sh\n");
        assert!(
            replace_crontab_block(&malformed, CRONTAB_BEGIN_MARKER, CRONTAB_END_MARKER, None)
                .is_err()
        );
    }

    #[test]
    fn non_default_lpm_home_gets_distinct_os_dispatcher_identifiers() {
        let custom_a = Path::new("/tmp/lpm-cron-home-a");
        let custom_b = Path::new("/tmp/lpm-cron-home-b");
        assert_ne!(macos_cron_service_label(custom_a), CRON_SERVICE_LABEL);
        assert_ne!(
            macos_cron_service_label(custom_a),
            macos_cron_service_label(custom_b)
        );
        assert_ne!(linux_cron_unit_base(custom_a), LINUX_CRON_UNIT_BASE);
        assert_ne!(linux_crontab_markers(custom_a).0, CRONTAB_BEGIN_MARKER);
        assert_ne!(
            windows_cron_task_name("S-1-5-21-1001", custom_a),
            windows_cron_task_name("S-1-5-21-1001", custom_b)
        );
    }

    #[test]
    fn strip_linux_deleted_suffix_recovers_replaced_binary_path() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("lpm");
        std::fs::write(&live, b"binary").unwrap();
        let deleted = PathBuf::from(format!("{} (deleted)", live.display()));
        assert_eq!(strip_linux_deleted_suffix(deleted), live);
    }

    #[test]
    fn windows_cron_task_xml_escapes_unicode_paths_and_caps_triggers_at_48() {
        let custom_home = Path::new(r"C:\Users\Çağrı\.lpm");
        assert!(
            windows_cron_task_name("S-1-5-21-1001", custom_home)
                .starts_with(r"\LPM Cron (S-1-5-21-1001")
        );
        let system_dir = Path::new(r"C:\Windows\System32");
        let xml = render_windows_cron_task_xml(
            Path::new(r"C:\Users\Çağrı\R&D <bin>\lpm.exe"),
            Path::new(r"C:\Users\Çağrı\.lpm"),
            "S-1-5-21-1001",
            system_dir,
            &WakeHints::DailyPairs(vec![(2, 30)]),
        );
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<Priority>5</Priority>"));
        assert!(xml.contains("<StartWhenAvailable>true</StartWhenAvailable>"));
        assert!(xml.contains(&system_dir.join("conhost.exe").display().to_string()));
        assert!(xml.contains("--headless"));
        assert_eq!(
            user_service::windows_task_home(xml.as_bytes()),
            Some(PathBuf::from(r"C:\Users\Çağrı\.lpm"))
        );

        // 48 daily pairs + 1 logon trigger would exceed 48 -> must fall back to PT1M.
        let pairs_48: Vec<(u8, u8)> = (0..48u8).map(|i| (i / 2, (i % 2) * 30)).collect();
        let xml_fallback = render_windows_cron_task_xml(
            Path::new(r"C:\lpm\lpm.exe"),
            Path::new(r"C:\lpm\.lpm"),
            "S-1-5-21-1001",
            Path::new(r"C:\Windows\System32"),
            &WakeHints::DailyPairs(pairs_48),
        );
        assert!(xml_fallback.contains("<Interval>PT1M</Interval>"));
    }

    #[cfg(unix)]
    fn write_fake_launchctl(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("launchctl");
        std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[cfg(unix)]
    #[test]
    fn failed_agent_bootstrap_leaves_no_plist() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let plist_path = dir.path().join("LaunchAgents").join("dev.lpm.cron.plist");
        let exe = dir.path().join("lpm");
        std::fs::write(&exe, b"bin").unwrap();

        // 1. Missing GUI domain fails with `cron.desktop_session_required` and writes no plist.
        let headless_launchctl = write_fake_launchctl(
            dir.path(),
            r#"
case "$1" in
  print) echo "Could not find domain" >&2; exit 113 ;;
  *) exit 1 ;;
esac
"#,
        );
        let err = sync_macos_dispatcher_with_launchctl(
            &headless_launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
            &home,
            &exe,
            &WakeHints::EveryMinute,
            DispatcherSyncMode::EnableAndSync,
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "cron.desktop_session_required");
        assert!(!plist_path.exists(), "headless failure must leave no plist");

        // 2. When GUI domain exists but `bootstrap` fails, the newly written plist is removed.
        let failing_bootstrap = write_fake_launchctl(
            dir.path(),
            r#"
case "$1" in
  print) exit 0 ;;
  enable) exit 0 ;;
  bootout) exit 3 ;;
  bootstrap) echo "Bootstrap failed: 5: Input/output error" >&2; exit 5 ;;
  *) exit 1 ;;
esac
"#,
        );
        let err2 = sync_macos_dispatcher_with_launchctl(
            &failing_bootstrap,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
            &home,
            &exe,
            &WakeHints::EveryMinute,
            DispatcherSyncMode::EnableAndSync,
        )
        .unwrap_err();
        assert_eq!(err2.error_code(), "cron.backend_unavailable");
        assert!(
            !plist_path.exists(),
            "failed bootstrap must remove newly created plist"
        );
    }

    #[cfg(unix)]
    #[test]
    fn repair_enables_a_disabled_agent_before_loading_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let plist_path = dir.path().join("LaunchAgents").join("dev.lpm.cron.plist");
        let exe = dir.path().join("lpm");
        std::fs::write(&exe, b"bin").unwrap();
        let state_file = dir.path().join("disabled.flag");
        let log_file = dir.path().join("calls.log");
        std::fs::write(&state_file, b"disabled").unwrap();

        let launchctl = write_fake_launchctl(
            dir.path(),
            &format!(
                r#"
echo "$*" >> "{log}"
case "$1" in
  print)
    if [ "$2" = "gui/501" ]; then exit 0; fi
    if [ -f "{state}" ]; then exit 113; fi
    exit 0
    ;;
  print-disabled)
    if [ -f "{state}" ]; then
      echo '    "dev.lpm.cron" => disabled'
    fi
    exit 0
    ;;
  enable)
    rm -f "{state}"
    exit 0
    ;;
  bootout)
    exit 0
    ;;
  bootstrap)
    if [ -f "{state}" ]; then
      echo "Bootstrap failed: 5: Input/output error" >&2
      exit 5
    fi
    exit 0
    ;;
  *) exit 1 ;;
esac
"#,
                log = log_file.display(),
                state = state_file.display(),
            ),
        );

        // Before repair: even if a plist file exists on disk, inspection asks launchctl.
        std::fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
        std::fs::write(&plist_path, b"stale plist").unwrap();
        let before = inspect_macos_dispatcher_with_launchctl(
            &launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
        );
        assert!(!before.installed);
        assert!(before.disabled);

        // Repair uses `EnableAndSync`: `enable` runs BEFORE `bootout` and `bootstrap`.
        let outcome = sync_macos_dispatcher_with_launchctl(
            &launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
            &home,
            &exe,
            &WakeHints::EveryMinute,
            DispatcherSyncMode::EnableAndSync,
        )
        .unwrap();
        assert!(outcome.installed);

        let calls = std::fs::read_to_string(&log_file).unwrap();
        let enable_pos = calls.find("enable gui/501/dev.lpm.cron").unwrap();
        let bootout_pos = calls.find("bootout gui/501/dev.lpm.cron").unwrap();
        let bootstrap_pos = calls.find("bootstrap gui/501 ").unwrap();
        assert!(
            enable_pos < bootout_pos,
            "enable must precede bootout: {calls}"
        );
        assert!(
            bootout_pos < bootstrap_pos,
            "bootout must precede bootstrap: {calls}"
        );

        let after = inspect_macos_dispatcher_with_launchctl(
            &launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
        );
        assert!(after.installed);
        assert!(!after.disabled);
    }

    #[cfg(unix)]
    #[test]
    fn background_refresh_does_not_enable_a_disabled_agent() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let plist_path = dir.path().join("LaunchAgents").join("dev.lpm.cron.plist");
        let exe = dir.path().join("lpm");
        std::fs::write(&exe, b"bin").unwrap();
        let log_file = dir.path().join("calls.log");

        let launchctl = write_fake_launchctl(
            dir.path(),
            &format!(
                r#"
echo "$*" >> "{log}"
case "$1" in
  print)
    if [ "$2" = "gui/501" ]; then exit 0; fi
    exit 113
    ;;
  print-disabled)
    echo '    "dev.lpm.cron" => disabled'
    exit 0
    ;;
  *) exit 1 ;;
esac
"#,
                log = log_file.display(),
            ),
        );

        let outcome = sync_macos_dispatcher_with_launchctl(
            &launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
            &home,
            &exe,
            &WakeHints::EveryMinute,
            DispatcherSyncMode::SyncWithoutEnable,
        )
        .unwrap();
        assert!(!outcome.installed);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "cron.dispatcher_disabled")
        );
        let calls = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            !calls.contains("enable "),
            "background refresh must never enable a disabled agent: {calls}"
        );
        assert!(
            !calls.contains("bootstrap "),
            "background refresh must not bootstrap a disabled agent: {calls}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn failed_bootstrap_after_bootout_restores_and_rebootstraps_previous_plist() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let plist_path = dir.path().join("LaunchAgents").join("dev.lpm.cron.plist");
        let exe = dir.path().join("lpm");
        std::fs::write(&exe, b"bin").unwrap();
        std::fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
        let original_plist = b"<plist>previous-valid-plist</plist>";
        std::fs::write(&plist_path, original_plist).unwrap();

        let log_file = dir.path().join("calls.log");
        let attempt_file = dir.path().join("bootstrap.attempt");
        let launchctl = write_fake_launchctl(
            dir.path(),
            &format!(
                r#"
echo "$*" >> "{log}"
case "$1" in
  print)
    if [ "$2" = "gui/501" ]; then exit 0; fi
    exit 113
    ;;
  print-disabled)
    exit 0
    ;;
  enable|bootout)
    exit 0
    ;;
  bootstrap)
    if [ ! -f "{attempt}" ]; then
      touch "{attempt}"
      echo "Bootstrap failed: 5: Input/output error" >&2
      exit 5
    fi
    exit 0
    ;;
  *) exit 1 ;;
esac
"#,
                log = log_file.display(),
                attempt = attempt_file.display(),
            ),
        );

        let err = sync_macos_dispatcher_with_launchctl(
            &launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
            &home,
            &exe,
            &WakeHints::EveryMinute,
            DispatcherSyncMode::EnableAndSync,
        )
        .expect_err("initial bootstrap failure must return an error");
        assert!(err.to_string().contains("Bootstrap failed"), "err: {err}");
        assert_eq!(
            std::fs::read(&plist_path).unwrap(),
            original_plist,
            "previous plist must be restored on bootstrap failure"
        );
        let calls = std::fs::read_to_string(&log_file).unwrap();
        let bootstrap_count = calls
            .lines()
            .filter(|line| line.starts_with("bootstrap gui/501 "))
            .count();
        assert_eq!(
            bootstrap_count, 2,
            "failed bootstrap after bootout must re-bootstrap the restored previous plist: {calls}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn headless_inspection_marks_desktop_session_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let plist_path = dir.path().join("LaunchAgents").join("dev.lpm.cron.plist");
        let launchctl = write_fake_launchctl(
            dir.path(),
            r#"
case "$1" in
  print) exit 113 ;;
  *) exit 1 ;;
esac
"#,
        );
        let inspection = inspect_macos_dispatcher_with_launchctl(
            &launchctl,
            "gui/501",
            CRON_SERVICE_LABEL,
            &plist_path,
        );
        assert!(!inspection.installed);
        assert!(inspection.desktop_session_unavailable);
        assert!(!inspection.disabled);
    }
}
