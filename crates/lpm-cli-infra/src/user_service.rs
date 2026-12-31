//! Shared per-user OS service primitives for macOS (`launchd`), Linux
//! (`systemd --user`), and Windows (`schtasks`).

use lpm_common::LpmError;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
pub(crate) enum UserServiceError {
    Io(std::io::Error),
    Message(String),
}

impl UserServiceError {
    pub(crate) fn into_proxy_error(self) -> LpmError {
        match self {
            Self::Io(error) => LpmError::Io(error),
            Self::Message(message) => LpmError::Proxy(message),
        }
    }

    pub(crate) fn into_cron_error(self) -> LpmError {
        match self {
            Self::Io(error) => LpmError::Io(error),
            Self::Message(message) => LpmError::Cron {
                code: "cron.backend_unavailable",
                message,
            },
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_launch_agent_path(label: &str) -> Result<PathBuf, UserServiceError> {
    let home = dirs::home_dir().ok_or_else(|| {
        UserServiceError::Message(
            "could not determine home directory for LaunchAgent install".into(),
        )
    })?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist")))
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_gui_domain() -> String {
    // SAFETY: `getuid` has no preconditions and does not dereference pointers.
    format!("gui/{}", unsafe { libc::getuid() })
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_launchctl_target(label: &str) -> String {
    format!("{}/{}", macos_gui_domain(), label)
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_system_launchctl_target(label: &str) -> String {
    format!("system/{label}")
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn linux_systemd_user_dir_from(
    xdg_config_home: Option<std::ffi::OsString>,
    home: Option<PathBuf>,
) -> Result<PathBuf, UserServiceError> {
    let config_home = xdg_config_home
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home.map(|home| home.join(".config")))
        .ok_or_else(|| {
            UserServiceError::Message(
                "could not determine config directory for systemd user unit".into(),
            )
        })?;
    Ok(config_home.join("systemd").join("user"))
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_systemd_user_dir() -> Result<PathBuf, UserServiceError> {
    linux_systemd_user_dir_from(std::env::var_os("XDG_CONFIG_HOME"), dirs::home_dir())
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_systemd_user_unit_path(label: &str) -> Result<PathBuf, UserServiceError> {
    Ok(linux_systemd_user_dir()?.join(linux_systemd_unit_name(label)))
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_systemd_unit_name(label: &str) -> String {
    format!("{label}.service")
}

#[cfg(target_os = "linux")]
pub(crate) fn write_unix_launcher_script(
    launcher_path: &Path,
    script: &str,
) -> Result<(), UserServiceError> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = launcher_path.parent() {
        std::fs::create_dir_all(parent).map_err(UserServiceError::Io)?;
    }
    std::fs::write(launcher_path, script).map_err(UserServiceError::Io)?;
    std::fs::set_permissions(launcher_path, std::fs::Permissions::from_mode(0o700))
        .map_err(UserServiceError::Io)?;
    Ok(())
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn render_unix_launcher_script(
    exe: &Path,
    args: &[String],
    lpm_home: &Path,
    working_dir: &Path,
) -> String {
    let mut command = Vec::with_capacity(1 + args.len());
    command.push(exe.display().to_string());
    command.extend(args.iter().cloned());
    let command = command
        .iter()
        .map(|arg| shlex::try_quote(arg).unwrap_or_else(|_| arg.into()))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "#!/bin/sh\nexport LPM_HOME={}\ncd {} || exit 1\nexec {command}\n",
        shlex::try_quote(&lpm_home.display().to_string()).unwrap_or_default(),
        shlex::try_quote(&working_dir.display().to_string()).unwrap_or_default(),
    )
}

/// Prefix placed before the hex-encoded UTF-8 `LPM_HOME` in Task Scheduler XML
/// `<Documentation>` so `schtasks /Query /XML` preserves non-ASCII paths in any
/// console code page.
#[cfg(any(test, windows))]
pub(crate) const WINDOWS_TASK_HOME_LABEL: &str = "LPM_HOME as UTF-8, in hex: ";

#[cfg(any(test, windows))]
pub(crate) fn windows_task_home(definition: &[u8]) -> Option<PathBuf> {
    let documentation =
        windows_task_element_text(&windows_task_definition_text(definition), "Documentation")?;
    let encoded = documentation.trim().strip_prefix(WINDOWS_TASK_HOME_LABEL)?;
    let home = String::from_utf8(hex::decode(encoded.trim()).ok()?).ok()?;
    Some(PathBuf::from(home))
}

#[cfg(any(test, windows))]
pub(crate) fn windows_task_definition_text(definition: &[u8]) -> String {
    let utf16 = definition
        .strip_prefix(&[0xFF, 0xFE])
        .or_else(|| (definition.get(1) == Some(&0)).then_some(definition));
    match utf16 {
        Some(utf16) => String::from_utf16_lossy(
            &utf16
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| u16::from_le_bytes(*unit))
                .collect::<Vec<_>>(),
        ),
        None => String::from_utf8_lossy(definition).into_owned(),
    }
}

#[cfg(any(test, windows))]
pub(crate) fn windows_task_element_text(text: &str, name: &str) -> Option<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let document = roxmltree::Document::parse(text).ok()?;
    let element = document
        .descendants()
        .find(|node| node.has_tag_name(name))?;
    element.text().map(str::to_owned)
}

#[cfg(windows)]
pub(crate) fn windows_installed_task_home(program: &Path, task: &str) -> Option<PathBuf> {
    let definition =
        run_checked_output(Command::new(program).args(["/Query", "/XML", "/TN", task])).ok()?;
    windows_task_home(&definition.stdout)
}

/// Writes `xml` as Task Scheduler expects it: UTF-16 LE with BOM.
#[cfg(windows)]
pub(crate) fn write_windows_task_xml(path: &Path, xml: &str) -> Result<(), UserServiceError> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend(unit.to_le_bytes());
    }
    std::fs::write(path, bytes).map_err(UserServiceError::Io)
}

#[cfg(windows)]
pub(crate) fn windows_user_sid() -> Result<String, UserServiceError> {
    lpm_sandbox::helper_appcontainer::setup::current_user_sid().map_err(|error| {
        UserServiceError::Message(format!(
            "couldn't read this Windows user's identity: {error}"
        ))
    })
}

/// Normalizes a Windows path for Task Scheduler command lines: strips `\\?\`
/// when it names the same file, removes trailing separators, and rejects `%`
/// which Task Scheduler expands as environment variable references.
#[cfg(windows)]
pub(crate) fn windows_plain_path(path: &Path, action: &str) -> Result<PathBuf, UserServiceError> {
    let text = path.to_string_lossy();
    let path = match text.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.as_bytes().get(1) == Some(&b':')
                && std::path::absolute(rest).is_ok_and(|absolute| absolute == Path::new(rest)) =>
        {
            PathBuf::from(rest)
        }
        _ => path.to_path_buf(),
    };
    let path: PathBuf = path.components().collect();
    if path.to_string_lossy().contains('%') {
        return Err(UserServiceError::Message(format!(
            "can't {action} through {}: Task Scheduler would read the `%` \
             in it as part of an environment variable",
            path.display()
        )));
    }
    Ok(path)
}

#[cfg(any(test, windows))]
pub(crate) fn quote_windows_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(any(test, windows))]
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg
        .bytes()
        .any(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\\'))
    {
        return arg.to_string();
    }

    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                quoted.push('\\');
            }
            quoted.push('"');
            backslashes = 0;
            continue;
        }
        for _ in 0..backslashes {
            quoted.push('\\');
        }
        backslashes = 0;
        quoted.push(ch);
    }
    for _ in 0..(backslashes * 2) {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

pub(crate) fn run_checked(command: &mut Command) -> Result<(), UserServiceError> {
    run_checked_output(command).map(|_| ())
}

pub(crate) fn run_checked_output(
    command: &mut Command,
) -> Result<std::process::Output, UserServiceError> {
    let output = command
        .stdin(std::process::Stdio::inherit())
        .output()
        .map_err(UserServiceError::Io)?;
    if output.status.success() {
        return Ok(output);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(UserServiceError::Message(format!(
        "`{}` failed with {}{}{}",
        format_command_for_error(command),
        output.status,
        if stderr.trim().is_empty() { "" } else { ": " },
        if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        }
    )))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn run_checked_inherited(command: &mut Command) -> Result<(), UserServiceError> {
    run_checked_status(command.stdout(std::process::Stdio::from(std::io::stderr())))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn run_checked_status(command: &mut Command) -> Result<(), UserServiceError> {
    let status = command.status().map_err(UserServiceError::Io)?;
    require_success(command, status)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn require_success(
    command: &Command,
    status: std::process::ExitStatus,
) -> Result<(), UserServiceError> {
    if status.success() {
        return Ok(());
    }
    Err(UserServiceError::Message(format!(
        "`{}` failed with {status}",
        format_command_for_error(command),
    )))
}

pub(crate) fn format_command_for_error(command: &Command) -> String {
    let mut parts = Vec::new();
    parts.push(command.get_program().to_string_lossy().to_string());
    parts.extend(
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string()),
    );
    parts.join(" ")
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_quote(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    )
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_command(exe: &Path, args: &[String]) -> String {
    std::iter::once(exe.display().to_string())
        .chain(args.iter().cloned())
        .map(|arg| systemd_quote(&arg.replace('$', "$$")))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_path_value(path: &Path) -> String {
    let value = path.display().to_string();
    let mut escaped = String::with_capacity(value.len());
    const HEX: &[u8; 16] = b"0123456789abcdef";

    for byte in value.bytes() {
        match byte {
            b'/' | b'.' | b'_' | b'-' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                escaped.push(byte as char);
            }
            _ => {
                escaped.push('\\');
                escaped.push('x');
                escaped.push(HEX[(byte >> 4) as usize] as char);
                escaped.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
    }

    escaped
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn install_linux_user_unit(program: &Path, unit: &str) -> Result<(), UserServiceError> {
    run_checked(Command::new(program).args(["--user", "daemon-reload"]))?;
    run_checked(Command::new(program).args(["--user", "enable", unit]))?;
    run_checked(Command::new(program).args(["--user", "restart", unit]))?;
    Ok(())
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn uninstall_linux_user_unit(
    program: &Path,
    unit: &str,
) -> Result<(), UserServiceError> {
    let state = run_checked_output(Command::new(program).args([
        "--user",
        "show",
        "--property=LoadState",
        "--value",
        unit,
    ]))?;
    if String::from_utf8_lossy(&state.stdout).trim() == "not-found" {
        return Ok(());
    }
    run_checked(Command::new(program).args(["--user", "disable", "--now", unit]))
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn uninstall_macos_user_agent(
    program: &Path,
    target: &str,
) -> Result<(), UserServiceError> {
    run_macos_bootout(Command::new(program).args(["bootout", target]))
}

#[cfg(any(windows, all(test, unix)))]
pub(crate) fn windows_user_task_exists(
    program: &Path,
    task: &str,
) -> Result<bool, UserServiceError> {
    let tasks = run_checked_output(Command::new(program).args(["/Query", "/FO", "CSV", "/NH"]))?;
    Ok(String::from_utf8_lossy(&tasks.stdout).lines().any(|line| {
        line.split(',').next().is_some_and(|name| {
            name.trim()
                .trim_matches('"')
                .trim_start_matches('\\')
                .eq_ignore_ascii_case(task.trim_start_matches('\\'))
        })
    }))
}

/// Stops and removes `task`, and says whether there was one.
#[cfg(any(windows, all(test, unix)))]
pub(crate) fn uninstall_windows_user_task(
    program: &Path,
    task: &str,
) -> Result<bool, UserServiceError> {
    if !windows_user_task_exists(program, task)? {
        return Ok(false);
    }
    run_checked(Command::new(program).args(["/End", "/TN", task]))?;
    run_checked(Command::new(program).args(["/Delete", "/TN", task, "/F"]))?;
    Ok(true)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn is_missing_macos_gui_domain_error(code: Option<i32>, stderr: &str) -> bool {
    matches!(code, Some(3 | 112 | 113))
        || stderr.contains("Could not find domain")
        || stderr.contains("Could not find service")
        || (code == Some(125) && stderr.contains("Domain does not support specified action"))
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn macos_gui_domain_available(
    program: &Path,
    domain: &str,
) -> Result<bool, UserServiceError> {
    let output = Command::new(program)
        .args(["print", domain])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(UserServiceError::Io)?;
    Ok(output.status.success())
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn macos_service_loaded(program: &Path, target: &str) -> bool {
    Command::new(program)
        .args(["print", target])
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|out| out.status.success())
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn macos_service_disabled(program: &Path, domain: &str, label: &str) -> bool {
    let Ok(output) = Command::new(program)
        .args(["print-disabled", domain])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let needle = format!("\"{label}\"");
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&needle)
            && let Some(rhs) = rest.trim().strip_prefix("=>")
        {
            let value = rhs.trim().trim_end_matches(';').trim();
            if matches!(value, "disabled" | "true") {
                return true;
            }
        }
    }
    false
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn run_macos_bootout(command: &mut Command) -> Result<(), UserServiceError> {
    let output = command
        .stdin(std::process::Stdio::inherit())
        .output()
        .map_err(UserServiceError::Io)?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() || is_missing_macos_gui_domain_error(output.status.code(), &stderr) {
        return Ok(());
    }
    Err(UserServiceError::Message(format!(
        "`{}` failed with {}: {}",
        format_command_for_error(command),
        output.status,
        stderr.trim()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::ffi::OsString;

    #[test]
    fn systemd_quote_escapes_percent_specifiers_without_doubling_dollars() {
        assert_eq!(
            systemd_quote("/home/user%h/$price/\"dir\""),
            "\"/home/user%%h/$price/\\\"dir\\\"\""
        );
    }

    #[test]
    fn systemd_command_escapes_percent_and_dollar_in_exec_start() {
        let rendered = systemd_command(
            Path::new("/opt/100%/$bin/lpm"),
            &[
                "internal-cron-tick".to_string(),
                "/tmp/%i/$HOME".to_string(),
            ],
        );
        assert_eq!(
            rendered,
            "\"/opt/100%%/$$bin/lpm\" \"internal-cron-tick\" \"/tmp/%%i/$$HOME\""
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_systemd_user_dir_ignores_empty_or_relative_xdg_config_home() {
        let home = Some(PathBuf::from("/home/alice"));
        let expected = PathBuf::from("/home/alice/.config/systemd/user");
        assert_eq!(
            linux_systemd_user_dir_from(Some(OsString::from("")), home.clone()).unwrap(),
            expected
        );
        assert_eq!(
            linux_systemd_user_dir_from(Some(OsString::from("relative/cfg")), home.clone())
                .unwrap(),
            expected
        );
        assert_eq!(
            linux_systemd_user_dir_from(Some(OsString::from("/custom/cfg")), home).unwrap(),
            PathBuf::from("/custom/cfg/systemd/user")
        );
    }

    #[cfg(unix)]
    #[test]
    fn macos_bootout_tolerates_missing_gui_domain_exit_125_over_ssh() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "echo 'Boot-out failed: 125: Domain does not support specified action' >&2; exit 125",
        ]);
        run_macos_bootout(&mut cmd).expect(
            "bootout in a headless SSH session without an Aqua GUI domain must succeed as a no-op",
        );
    }
}
