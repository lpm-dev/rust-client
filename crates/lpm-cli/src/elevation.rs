use std::path::Path;

use lpm_common::LpmError;

#[cfg(any(test, unix))]
const TRUSTED_SUDO_PATHS: &[&str] = &[
    "/usr/bin/sudo",
    "/bin/sudo",
    "/run/wrappers/bin/sudo",
    "/run/current-system/sw/bin/sudo",
];

/// Why a privileged helper didn't run, or failed. The area that ran it
/// decides which error that is (see [`ElevationError::into_error`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ElevationError {
    /// The person declined the system's elevation prompt.
    #[cfg_attr(
        not(any(windows, test)),
        expect(dead_code, reason = "only UAC reports a declined prompt")
    )]
    Declined(String),
    /// The change failed: the helper couldn't run elevated or exited
    /// unsuccessfully, or the work around it failed.
    Failed(String),
}

impl ElevationError {
    /// This failure as an error of the area that ran the helper, whose
    /// variant `area` builds from the message. A declined prompt is
    /// `ConfirmationDeclined` whichever area asked.
    pub(crate) fn into_error(self, area: impl FnOnce(String) -> LpmError) -> LpmError {
        match self {
            Self::Declined(message) => LpmError::ConfirmationDeclined(message),
            Self::Failed(message) => area(message),
        }
    }
}

impl std::fmt::Display for ElevationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declined(message) | Self::Failed(message) => formatter.write_str(message),
        }
    }
}

/// The first of [`TRUSTED_SUDO_PATHS`] that `candidate_exists` accepts.
#[cfg(any(test, unix))]
fn select_trusted_sudo(candidate_exists: impl Fn(&Path) -> bool) -> Option<&'static str> {
    TRUSTED_SUDO_PATHS
        .iter()
        .copied()
        .find(|candidate| candidate_exists(Path::new(candidate)))
}

/// The root-owned `sudo` at a fixed system path, never one found on `PATH`,
/// where a project's `node_modules/.bin` could supply a look-alike.
#[cfg(unix)]
pub(crate) fn trusted_sudo() -> Option<&'static Path> {
    select_trusted_sudo(trusted_sudo_candidate).map(Path::new)
}

/// System directories that commands run through `sudo` are looked up in,
/// so the caller's `PATH` can't choose what runs as root.
#[cfg(unix)]
pub(crate) const ROOT_COMMAND_PATH: &str =
    "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin";

#[cfg(any(test, unix))]
pub(crate) fn trusted_sudo_not_found_message(helper: &str) -> String {
    format!(
        "LPM CLI did not find a trusted sudo executable for the privileged {helper} helper. Candidate paths: {}",
        TRUSTED_SUDO_PATHS.join(", ")
    )
}

pub(crate) fn run_current_exe_helper(
    args: &[String],
    prompt: &str,
    helper: &str,
) -> Result<(), ElevationError> {
    let exe = std::env::current_exe().map_err(|error| {
        ElevationError::Failed(format!(
            "could not resolve the current executable for the privileged {helper} helper: {error}"
        ))
    })?;
    run_exe_helper(&exe, args, prompt, helper)
}

/// Runs `exe`, an LPM executable, elevated as the privileged `helper`.
pub(crate) fn run_exe_helper(
    exe: &Path,
    args: &[String],
    prompt: &str,
    helper: &str,
) -> Result<(), ElevationError> {
    // `lpx` reads every command line as `lpx dlx …`, so an elevated `lpx`
    // would run a package named after the helper instead of the helper.
    if exe.file_stem() == Some(std::ffi::OsStr::new("lpx")) {
        return Err(ElevationError::Failed(format!(
            "the privileged {helper} helper runs from lpm, not lpx"
        )));
    }
    run_platform_helper(exe, args, prompt, helper)
}

#[cfg(unix)]
fn run_platform_helper(
    exe: &Path,
    args: &[String],
    prompt: &str,
    helper: &str,
) -> Result<(), ElevationError> {
    let Some(sudo) = select_trusted_sudo(trusted_sudo_candidate) else {
        return Err(ElevationError::Failed(trusted_sudo_not_found_message(
            helper,
        )));
    };

    let status = std::process::Command::new(sudo)
        .arg("-p")
        .arg(prompt)
        .arg("--")
        .arg(exe)
        .args(args)
        .status()
        .map_err(|error| {
            ElevationError::Failed(format!(
                "could not run the privileged {helper} helper with {sudo}: {error}"
            ))
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(ElevationError::Failed(format!(
            "privileged {helper} helper exited with {status}"
        )))
    }
}

#[cfg(unix)]
fn trusted_sudo_candidate(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    std::fs::metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    })
}

#[cfg(windows)]
fn run_platform_helper(
    exe: &Path,
    args: &[String],
    _prompt: &str,
    helper: &str,
) -> Result<(), ElevationError> {
    run_windows_elevated_helper(exe, args, helper)
}

#[cfg(not(any(unix, windows)))]
fn run_platform_helper(
    _exe: &Path,
    _args: &[String],
    _prompt: &str,
    helper: &str,
) -> Result<(), ElevationError> {
    Err(ElevationError::Failed(format!(
        "privileged {helper} helpers are not available on this platform"
    )))
}

#[cfg(windows)]
fn run_windows_elevated_helper(
    exe: &Path,
    args: &[String],
    helper: &str,
) -> Result<(), ElevationError> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    struct ProcessHandle(HANDLE);

    impl ProcessHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    // SAFETY: This handle came from ShellExecuteExW with
                    // SEE_MASK_NOCLOSEPROCESS and is owned by this guard.
                    CloseHandle(self.0);
                }
            }
        }
    }

    let verb = wide_str("runas");
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let parameters = wide_str(&quote_windows_args(args));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };

    let launched = unsafe {
        // SAFETY: `info` points to a fully initialized SHELLEXECUTEINFOW. The
        // UTF-16 buffers are null-terminated and live until this call returns.
        ShellExecuteExW(&mut info)
    };
    if launched == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(ElevationError::Declined(format!(
                "Windows elevation was cancelled for the privileged {helper} helper"
            )));
        }
        return Err(ElevationError::Failed(format!(
            "could not run the privileged {helper} helper with Windows UAC: {error}"
        )));
    }
    if info.hProcess.is_null() {
        return Err(ElevationError::Failed(format!(
            "the privileged {helper} helper did not return a Windows process handle"
        )));
    }

    let process = ProcessHandle(info.hProcess);
    let wait = unsafe {
        // SAFETY: `process.raw()` is the live process handle returned by
        // ShellExecuteExW and remains owned by `process` during this wait.
        WaitForSingleObject(process.raw(), INFINITE)
    };
    if wait == WAIT_FAILED {
        return Err(ElevationError::Failed(format!(
            "could not wait for the privileged {helper} helper: {}",
            std::io::Error::last_os_error()
        )));
    }
    if wait != WAIT_OBJECT_0 {
        return Err(ElevationError::Failed(format!(
            "waiting for the privileged {helper} helper returned 0x{wait:08X}"
        )));
    }

    let mut exit_code = 1u32;
    let got_exit = unsafe {
        // SAFETY: `process.raw()` remains valid after the successful wait, and
        // `exit_code` is a valid out pointer for GetExitCodeProcess.
        GetExitCodeProcess(process.raw(), &mut exit_code)
    };
    if got_exit == 0 {
        return Err(ElevationError::Failed(format!(
            "could not read the privileged {helper} helper exit code: {}",
            std::io::Error::last_os_error()
        )));
    }
    if exit_code == 0 {
        Ok(())
    } else {
        Err(ElevationError::Failed(format!(
            "privileged {helper} helper exited with code {exit_code}"
        )))
    }
}

#[cfg(windows)]
fn wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub(crate) fn quote_windows_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(any(test, windows))]
fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg
        .bytes()
        .any(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b'\"' | b'\\'))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_elevation_uses_nixos_sudo_wrapper_when_fhs_paths_are_absent() {
        let sudo = select_trusted_sudo(|path| path == Path::new("/run/wrappers/bin/sudo"));

        assert_eq!(sudo, Some("/run/wrappers/bin/sudo"));
    }

    #[test]
    fn unix_elevation_does_not_search_untrusted_paths() {
        let sudo = select_trusted_sudo(|path| path == Path::new("/tmp/sudo"));

        assert_eq!(sudo, None);
    }

    #[test]
    fn a_failed_helper_takes_the_code_of_the_area_that_ran_it() {
        let failed = || ElevationError::Failed("privileged hosts-file helper exited with 1".into());

        assert_eq!(failed().into_error(LpmError::Cert).error_code(), "cert");
        assert_eq!(failed().into_error(LpmError::Config).error_code(), "config");
        assert_eq!(
            failed().into_error(LpmError::Hosts).to_string(),
            "hosts file error: privileged hosts-file helper exited with 1"
        );
    }

    #[test]
    fn a_declined_elevation_prompt_is_a_declined_confirmation_in_any_area() {
        let declined = ElevationError::Declined(
            "Windows elevation was cancelled for the privileged certificate-trust helper".into(),
        );

        assert_eq!(
            declined.to_string(),
            "Windows elevation was cancelled for the privileged certificate-trust helper"
        );
        assert_eq!(
            declined.into_error(LpmError::Cert).error_code(),
            "confirmation_declined"
        );
    }

    #[test]
    fn unix_missing_sudo_error_uses_simple_past_and_separate_sentences() {
        assert_eq!(
            trusted_sudo_not_found_message("security policy"),
            format!(
                "LPM CLI did not find a trusted sudo executable for the privileged security policy helper. Candidate paths: {}",
                TRUSTED_SUDO_PATHS.join(", ")
            )
        );
    }

    #[test]
    fn windows_arg_quoting_escapes_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(
            quote_windows_arg(r#"C:\Program Files\LPM\lpm-rs.exe"#),
            r#""C:\Program Files\LPM\lpm-rs.exe""#
        );
        assert_eq!(
            quote_windows_arg(r#"host"alias.test"#),
            r#""host\"alias.test""#
        );
        assert_eq!(quote_windows_arg(r#"C:\Temp\"#), r#""C:\Temp\\""#);
    }
}
