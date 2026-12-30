use lpm_common::LpmError;

pub(super) fn request_native_approval(prompt: &str) -> Result<bool, LpmError> {
    if let Some(result) = super::test_native_auth_override() {
        return match result.as_str() {
            "approve" => Ok(true),
            "deny" => Ok(false),
            "error" => Err(LpmError::NativeApproval(
                "test native security approval backend forced an error".into(),
            )),
            other => Err(LpmError::Internal(format!(
                "test native security approval override must be one of: approve | deny | error (got `{other}`)"
            ))),
        };
    }

    request_platform_approval(prompt)
}

#[cfg(target_os = "macos")]
fn request_platform_approval(prompt: &str) -> Result<bool, LpmError> {
    request_macos_local_authentication(prompt)
}

#[cfg(target_os = "linux")]
fn request_platform_approval(prompt: &str) -> Result<bool, LpmError> {
    use std::io::{IsTerminal as _, Write as _};

    let file_allowed = lpm_common::key_storage::use_file_key_storage_checked()
        .map_err(LpmError::SecurityApprovalStore)?;
    let config_persists_file = lpm_common::key_storage::config_persists_file_key_storage()
        .map_err(LpmError::SecurityApprovalStore)?;
    let managed_allows = lpm_common::key_storage::managed_policy_file_key_storage_setting()
        .map_err(LpmError::SecurityApprovalStore)?
        == Some(true);
    let file_key_storage_persisted = headless_linux_file_key_storage_persisted(
        file_allowed,
        config_persists_file,
        managed_allows,
    );
    let env_file_mode_only = file_allowed && !file_key_storage_persisted;
    let pkexec_cmd = linux_native_auth_command_with_context(PKEXEC_PATHS, env_file_mode_only);
    let interactive_tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let automated = super::helpers::is_automation(false);

    if should_use_headless_linux_tty_prompt(
        file_key_storage_persisted,
        pkexec_cmd.is_ok(),
        interactive_tty,
        automated,
    ) {
        return prompt_headless_linux_tty_confirmation(prompt);
    }

    let command = pkexec_cmd?;
    let _ = writeln!(std::io::stderr(), "{}", format_linux_pkexec_notice(prompt));
    run_native_auth_command(command)
}

#[cfg(any(target_os = "linux", test))]
fn format_linux_pkexec_notice(prompt: &str) -> String {
    format!("LPM security approval: {prompt}")
}

#[cfg(any(target_os = "linux", test))]
fn headless_linux_file_key_storage_persisted(
    file_allowed: bool,
    config_persists_file: bool,
    managed_allows: bool,
) -> bool {
    file_allowed && (config_persists_file || managed_allows)
}

#[cfg(any(target_os = "linux", test))]
fn should_use_headless_linux_tty_prompt(
    file_key_storage_persisted: bool,
    has_pkexec: bool,
    interactive_tty: bool,
    automated: bool,
) -> bool {
    file_key_storage_persisted && !has_pkexec && interactive_tty && !automated
}

#[cfg(target_os = "linux")]
fn prompt_headless_linux_tty_confirmation(prompt: &str) -> Result<bool, LpmError> {
    use std::io::{BufRead as _, Write as _};

    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|err| {
            LpmError::NativeApproval(format!(
                "headless security approval requires a controlling terminal (/dev/tty): {err}"
            ))
        })?;
    let mut writer = &tty;
    writeln!(
        writer,
        "LPM security approval (headless file key storage):\n  {prompt}"
    )?;
    write!(writer, "Type `yes` to approve (anything else cancels): ")?;
    writer.flush()?;

    let mut reader = std::io::BufReader::new(&tty);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line)?;
    if bytes == 0 {
        return Ok(false);
    }
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

#[cfg(any(target_os = "linux", test))]
const PKEXEC_PATHS: &[&str] = &[
    "/usr/bin/pkexec",
    "/bin/pkexec",
    "/run/wrappers/bin/pkexec",
    "/run/current-system/sw/bin/pkexec",
];

#[cfg(any(target_os = "linux", test))]
fn linux_native_auth_unavailable_message(env_file_mode_only: bool) -> String {
    if env_file_mode_only {
        "native security approval requires an administrator-owned polkit pkexec executable in a system directory (on headless Linux, `LPM_KEY_STORAGE=file` alone does not authorize interactive TTY confirmation; persist it with `lpm config set key-storage file`, or use `lpm ci --trust-committed-approvals` in CI)".into()
    } else {
        "native security approval requires an administrator-owned polkit pkexec executable in a system directory (on headless Linux, persist file key storage with `lpm config set key-storage file` for interactive TTY confirmation, or use `lpm ci --trust-committed-approvals` in CI)".into()
    }
}

/// polkit's `pkexec` at the first of `candidates` an administrator owns,
/// set to run `/bin/true` once the person approves.
#[cfg(test)]
fn linux_native_auth_command(candidates: &[&str]) -> Result<std::process::Command, LpmError> {
    linux_native_auth_command_with_context(candidates, false)
}

#[cfg(any(target_os = "linux", test))]
fn linux_native_auth_command_with_context(
    candidates: &[&str],
    env_file_mode_only: bool,
) -> Result<std::process::Command, LpmError> {
    let program = candidates
        .iter()
        .find(|path| trusted_native_auth_program(std::path::Path::new(path)))
        .ok_or_else(|| {
            LpmError::NativeApproval(linux_native_auth_unavailable_message(env_file_mode_only))
        })?;
    let mut command = std::process::Command::new(program);
    command.arg("/bin/true");
    Ok(command)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn trusted_native_auth_program(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(metadata) = std::fs::metadata(&canonical) else {
        return false;
    };
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return false;
    }
    [path.parent(), canonical.parent()]
        .into_iter()
        .flatten()
        .all(|parent| {
            parent.ancestors().all(|dir| {
                std::fs::metadata(dir).is_ok_and(|metadata| {
                    metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
                })
            })
        })
}

#[cfg(all(test, not(unix)))]
fn trusted_native_auth_program(_path: &std::path::Path) -> bool {
    false
}

#[cfg(target_os = "windows")]
fn request_platform_approval(prompt: &str) -> Result<bool, LpmError> {
    match request_windows_hello_approval(prompt)? {
        WindowsHelloVerificationAction::Approved => Ok(true),
        WindowsHelloVerificationAction::Denied => Ok(false),
        WindowsHelloVerificationAction::FailClosed(reason) => {
            Err(windows_hello_unavailable_error(reason))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn request_platform_approval(prompt: &str) -> Result<bool, LpmError> {
    Err(LpmError::NativeApproval(format!(
        "native security approval is not implemented for this platform; prompt was: {prompt}"
    )))
}

#[cfg(any(target_os = "linux", test))]
fn run_native_auth_command(mut command: std::process::Command) -> Result<bool, LpmError> {
    match command.status() {
        Ok(status) => Ok(status.success()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(LpmError::NativeApproval(
            "native security approval is unavailable on this machine; use managed policy or install a supported desktop auth backend".into(),
        )),
        Err(err) => Err(LpmError::NativeApproval(format!(
            "native security approval failed to launch: {err}"
        ))),
    }
}

#[cfg(target_os = "windows")]
fn request_windows_hello_approval(
    prompt: &str,
) -> Result<WindowsHelloVerificationAction, LpmError> {
    use super::windows_hello_bindings::{
        GetConsoleWindow, IUserConsentVerifierInterop, RPC_E_CHANGED_MODE,
        UserConsentVerificationResult, UserConsentVerifier,
    };
    use windows_core::{HSTRING, factory};
    use windows_future::IAsyncOperation;

    let _apartment = WindowsRuntimeApartment::initialize(RPC_E_CHANGED_MODE)?;
    let availability = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|operation| operation.join())
        .map_err(|err| {
            LpmError::NativeApproval(format!(
                "native Windows security approval could not check Windows Hello availability: {err}"
            ))
        })?;
    match windows_hello_availability_action(availability.0) {
        WindowsHelloAvailabilityAction::UseWindowsHello => {}
        WindowsHelloAvailabilityAction::FailClosed(reason) => {
            return Ok(WindowsHelloVerificationAction::FailClosed(reason));
        }
    }

    let hwnd = dialog_owner(unsafe {
        // SAFETY: `GetConsoleWindow` only returns the HWND associated with this process's
        // console, or a null HWND when there is no console window.
        GetConsoleWindow()
    });
    let operation = if hwnd.is_null() {
        UserConsentVerifier::RequestVerificationAsync(prompt)
    } else {
        let interop =
            factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(|err| {
                LpmError::NativeApproval(format!(
                    "native Windows security approval could not load Windows Hello interop: {err}"
                ))
            })?;
        let message = HSTRING::from(prompt);
        unsafe {
            // SAFETY: `interop` is the activation factory for UserConsentVerifier, `hwnd`
            // is a window `dialog_owner` found for this process's console, and
            // `message` is a live HSTRING.
            interop.RequestVerificationForWindowAsync::<IAsyncOperation<UserConsentVerificationResult>>(
                hwnd, &message,
            )
        }
    }
    .map_err(|err| {
        LpmError::NativeApproval(format!(
            "native Windows security approval could not open Windows Hello: {err}"
        ))
    })?;

    let result = operation.join().map_err(|err| {
        LpmError::NativeApproval(format!(
            "native Windows security approval did not return a result: {err}"
        ))
    })?;
    Ok(windows_hello_verification_action(result.0))
}

/// The window Windows Hello's dialog opens over, for this process's console
/// window `console`, with the Win32 answers [`choose_dialog_owner`] needs.
#[cfg(target_os = "windows")]
fn dialog_owner(
    console: super::windows_hello_bindings::HWND,
) -> super::windows_hello_bindings::HWND {
    use super::windows_hello_bindings::{
        GA_ROOTOWNER, GetAncestor, GetForegroundWindow, HWND, IsWindowVisible, UINT,
    };

    let window = |hwnd: HWND| (!hwnd.is_null()).then_some(hwnd);
    choose_dialog_owner(
        window(console),
        // SAFETY: `GetAncestor` reads window relationships only, and answers
        // null for a window that no longer exists.
        |console| window(unsafe { GetAncestor(console, GA_ROOTOWNER as UINT) }),
        // SAFETY: `IsWindowVisible` reads the window's style only, and answers
        // false for a window that no longer exists.
        |owner| unsafe { IsWindowVisible(owner) }.as_bool(),
        // SAFETY: `GetForegroundWindow` takes no arguments and may answer null.
        || window(unsafe { GetForegroundWindow() }),
    )
    .unwrap_or(std::ptr::null_mut())
}

/// The window Windows Hello's dialog opens over, for this process's console
/// window `console`. A classic console window is its own. Windows Terminal
/// draws a console in a hidden 0×0 window that it owns, and a dialog over
/// that opens at the screen's corner, so the dialog goes over the top-level
/// window that owns the console's, `root_owner`. A terminal that owns no
/// such window, as VS Code's can, leaves the window in front, `foreground`:
/// the terminal the command was just run from. With no console window, the
/// dialog opens over none.
#[cfg(any(target_os = "windows", test))]
fn choose_dialog_owner<W: Copy>(
    console: Option<W>,
    root_owner: impl FnOnce(W) -> Option<W>,
    is_visible: impl FnOnce(W) -> bool,
    foreground: impl FnOnce() -> Option<W>,
) -> Option<W> {
    let console = console?;
    let owner = root_owner(console).unwrap_or(console);
    if is_visible(owner) {
        return Some(owner);
    }
    Some(foreground().unwrap_or(owner))
}

#[cfg(target_os = "windows")]
struct WindowsRuntimeApartment {
    should_uninitialize: bool,
}

#[cfg(target_os = "windows")]
impl WindowsRuntimeApartment {
    fn initialize(changed_mode: windows_core::HRESULT) -> Result<Self, LpmError> {
        use super::windows_hello_bindings::{RO_INIT_MULTITHREADED, RoInitialize};

        // Every success code, including S_FALSE for a thread already in the
        // multithreaded apartment, takes a reference that needs `RoUninitialize`.
        match unsafe {
            // SAFETY: Initializes WinRT for the current thread before using WinRT APIs.
            RoInitialize(RO_INIT_MULTITHREADED)
        }
        .ok()
        {
            Ok(()) => Ok(Self {
                should_uninitialize: true,
            }),
            Err(err) if err.code() == changed_mode => Ok(Self {
                should_uninitialize: false,
            }),
            Err(err) => Err(LpmError::NativeApproval(format!(
                "native Windows security approval could not initialize Windows Runtime: {err}"
            ))),
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsRuntimeApartment {
    fn drop(&mut self) {
        if self.should_uninitialize {
            unsafe {
                // SAFETY: Paired with a successful `RoInitialize` on this thread.
                super::windows_hello_bindings::RoUninitialize();
            }
        }
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WindowsHelloAvailabilityAction {
    UseWindowsHello,
    FailClosed(&'static str),
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_hello_availability_action(code: i32) -> WindowsHelloAvailabilityAction {
    match code {
        0 => WindowsHelloAvailabilityAction::UseWindowsHello,
        1 => WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN is not available on this device",
        ),
        2 => WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN is not configured for this user",
        ),
        3 => WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN verification is disabled by policy",
        ),
        4 => WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN verification device is busy; try again",
        ),
        _ => WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN availability returned an unknown status",
        ),
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WindowsHelloVerificationAction {
    Approved,
    Denied,
    FailClosed(&'static str),
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_hello_verification_action(code: i32) -> WindowsHelloVerificationAction {
    match code {
        0 => WindowsHelloVerificationAction::Approved,
        1 => WindowsHelloVerificationAction::FailClosed(
            "Windows Hello or PIN is not available on this device",
        ),
        2 => WindowsHelloVerificationAction::FailClosed(
            "Windows Hello or PIN is not configured for this user",
        ),
        3 => WindowsHelloVerificationAction::FailClosed(
            "Windows Hello or PIN verification is disabled by policy",
        ),
        4 => WindowsHelloVerificationAction::FailClosed(
            "Windows Hello or PIN verification device is busy; try again",
        ),
        5 => WindowsHelloVerificationAction::Denied,
        6 => WindowsHelloVerificationAction::Denied,
        _ => WindowsHelloVerificationAction::FailClosed(
            "Windows Hello or PIN verification returned an unknown status",
        ),
    }
}

#[cfg(target_os = "windows")]
fn windows_hello_unavailable_error(reason: &str) -> LpmError {
    LpmError::NativeApproval(format!(
        "native Windows security approval is unavailable: {reason}"
    ))
}

#[cfg(target_os = "macos")]
#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {
    static LAErrorDomain: *const std::ffi::c_void;
}

/// Anchors a direct Mach-O symbol reference into `LocalAuthentication.framework`
/// so `-Wl,-dead_strip_dylibs` keeps it linked, and forces dyld's
/// `-delay_framework` initializer to run before `objc2-local-authentication`
/// resolves `LAContext` via `objc_getClass`.
#[cfg(target_os = "macos")]
#[inline(never)]
fn ensure_local_authentication_framework_linked() {
    // SAFETY: `LAErrorDomain` is an immortal framework global; a volatile read
    // triggers dyld's delay-init helper before `objc_getClass` and prevents
    // compiler reordering.
    let _ = unsafe { std::ptr::read_volatile(&raw const LAErrorDomain) };
}

#[cfg(target_os = "macos")]
fn request_macos_local_authentication(prompt: &str) -> Result<bool, LpmError> {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::LAContext;
    use std::sync::mpsc;

    ensure_local_authentication_framework_linked();
    // SAFETY: `new` returns a retained `LAContext` instance managed by objc2.
    let context = unsafe { LAContext::new() };
    let policy = macos_local_auth_policy();
    // SAFETY: The context is valid and `policy` is a public LA policy.
    if let Err(error) = unsafe { context.canEvaluatePolicy_error(policy) } {
        return Err(LpmError::NativeApproval(format!(
            "native macOS authentication is unavailable: {}",
            format_macos_auth_error(&error)
        )));
    }

    let fallback_title = macos_local_auth_fallback_title().map(NSString::from_str);
    // SAFETY: Both setters operate on a valid `LAContext`; the fallback title
    // is copied by LocalAuthentication when present and the reuse duration is
    // a scalar.
    unsafe {
        context.setLocalizedFallbackTitle(fallback_title.as_deref());
        context.setTouchIDAuthenticationAllowableReuseDuration(0.0);
    }
    let reason = NSString::from_str(&macos_local_auth_reason(prompt));
    let (tx, rx) = mpsc::channel();
    let reply: RcBlock<dyn Fn(Bool, *mut NSError)> =
        RcBlock::new(move |success: Bool, _error: *mut NSError| {
            let _ = tx.send(success.as_bool());
        });

    // SAFETY: `reason` is non-empty, `reply` is heap-backed and sendable, and
    // both the block and context remain alive until the callback is received.
    unsafe {
        context.evaluatePolicy_localizedReason_reply(policy, &reason, &reply);
    }

    rx.recv().map_err(|err| {
        LpmError::NativeApproval(format!(
            "native macOS authentication did not return a result: {err}"
        ))
    })
}

#[cfg(target_os = "macos")]
pub(super) fn macos_local_auth_policy() -> objc2_local_authentication::LAPolicy {
    objc2_local_authentication::LAPolicy::DeviceOwnerAuthentication
}

#[cfg(target_os = "macos")]
pub(super) fn macos_local_auth_fallback_title() -> Option<&'static str> {
    None
}

#[cfg(target_os = "macos")]
fn format_macos_auth_error(error: &objc2_foundation::NSError) -> String {
    format!("{} (code {})", error.localizedDescription(), error.code())
}

#[cfg(target_os = "macos")]
pub fn macos_local_auth_reason(prompt: &str) -> String {
    let trimmed = prompt.trim().trim_end_matches(['?', '.', '!']).trim();
    let trimmed = trimmed.strip_suffix(" now").unwrap_or(trimmed).trim();
    if trimmed.is_empty() {
        return "approve this LPM security action".to_string();
    }

    let mut chars = trimmed.chars();
    let first = chars.next().unwrap_or_default();
    let mut reason = String::with_capacity(trimmed.len());
    reason.extend(first.to_lowercase());
    reason.push_str(chars.as_str());
    reason
}

#[cfg(test)]
mod backend_tests {
    #[test]
    fn linux_native_approval_never_resolves_an_executable_from_caller_path() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("pkexec"),
            "fake authentication backend",
        )
        .unwrap();
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([(
            "PATH",
            Some(directory.path().as_os_str().to_owned()),
        )]);
        if let Ok(command) = super::linux_native_auth_command(super::PKEXEC_PATHS) {
            assert!(
                std::path::Path::new(command.get_program()).is_absolute(),
                "native approval must not search the caller's PATH"
            );
            assert_ne!(
                std::path::Path::new(command.get_program()).parent(),
                Some(directory.path())
            );
        }
    }

    #[test]
    fn polkit_approval_without_a_root_owned_pkexec_is_a_native_approval_error() {
        let directory = tempfile::tempdir().unwrap();
        let user_owned = directory.path().join("pkexec");
        std::fs::write(&user_owned, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&user_owned, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let error = super::linux_native_auth_command(&[
            "/nonexistent/lpm-native-approval-test/pkexec",
            user_owned.to_str().unwrap(),
        ])
        .unwrap_err();

        assert_eq!(error.error_code(), "native_approval");
        assert!(error.to_string().contains("polkit pkexec"), "{error}");
    }

    #[test]
    fn polkit_approval_whose_backend_cannot_start_is_a_native_approval_error() {
        let error = super::run_native_auth_command(std::process::Command::new(
            "/nonexistent/lpm-native-approval-test/pkexec",
        ))
        .unwrap_err();

        assert_eq!(error.error_code(), "native_approval");
        assert!(
            error.to_string().contains("unavailable on this machine"),
            "{error}"
        );
    }

    #[test]
    fn linux_pkexec_notice_surfaces_full_approval_context() {
        let notice = super::format_linux_pkexec_notice(
            "Approve trust-bulk-approve for widget in my-shop for 10m?",
        );
        assert!(notice.contains("trust-bulk-approve"));
        assert!(notice.contains("widget"));
        assert!(notice.contains("my-shop"));
        assert!(notice.contains("10m"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_local_authentication_framework_remains_loaded_for_la_context() {
        super::ensure_local_authentication_framework_linked();
        // SAFETY: constructing an LAContext has no preconditions and verifies
        // LocalAuthentication.framework stays linked under -Wl,-dead_strip_dylibs.
        let _context = unsafe { objc2_local_authentication::LAContext::new() };
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_hello_dialog_owner_tests {
    use super::dialog_owner;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, GetForegroundWindow, WINDOW_STYLE, WS_POPUP, WS_VISIBLE,
    };

    /// A 0×0 window of the predefined `STATIC` class, owned by `owner`.
    fn window(owner: HWND, style: WINDOW_STYLE) -> HWND {
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        // SAFETY: the class name is NUL-terminated and outlives the call; the
        // other pointers are null, which the call accepts.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                style,
                0,
                0,
                0,
                0,
                owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        assert!(!window.is_null(), "{}", std::io::Error::last_os_error());
        window
    }

    #[test]
    fn the_dialog_opens_over_the_terminal_window_that_owns_the_console_window() {
        let terminal = window(std::ptr::null_mut(), WS_POPUP | WS_VISIBLE);
        let pseudo_console = window(terminal, WS_POPUP);
        let unowned_pseudo_console = window(std::ptr::null_mut(), WS_POPUP);
        // SAFETY: `GetForegroundWindow` takes no arguments and may answer null.
        let foreground = unsafe { GetForegroundWindow() };

        assert_eq!(dialog_owner(pseudo_console.cast()), terminal.cast());
        assert_eq!(dialog_owner(terminal.cast()), terminal.cast());
        assert_eq!(
            dialog_owner(unowned_pseudo_console.cast()),
            if foreground.is_null() {
                unowned_pseudo_console.cast()
            } else {
                foreground.cast()
            }
        );
        assert!(dialog_owner(std::ptr::null_mut()).is_null());

        // SAFETY: the windows were created on this thread above.
        unsafe {
            DestroyWindow(unowned_pseudo_console);
            DestroyWindow(pseudo_console);
            DestroyWindow(terminal);
        }
    }
}

#[cfg(test)]
mod windows_hello_dialog_owner_choice_tests {
    use super::choose_dialog_owner;

    const CONSOLE: u32 = 1;
    const TERMINAL: u32 = 2;
    const FRONT: u32 = 3;

    fn choose(
        console: Option<u32>,
        root_owner: Option<u32>,
        visible: &[u32],
        foreground: Option<u32>,
    ) -> Option<u32> {
        choose_dialog_owner(
            console,
            |_| root_owner,
            |window| visible.contains(&window),
            || foreground,
        )
    }

    #[test]
    fn a_classic_console_window_holds_the_dialog() {
        assert_eq!(
            choose(Some(CONSOLE), Some(CONSOLE), &[CONSOLE], Some(FRONT)),
            Some(CONSOLE)
        );
        assert_eq!(
            choose(Some(CONSOLE), None, &[CONSOLE], Some(FRONT)),
            Some(CONSOLE)
        );
    }

    #[test]
    fn the_terminal_that_owns_a_hidden_console_window_holds_the_dialog() {
        assert_eq!(
            choose(Some(CONSOLE), Some(TERMINAL), &[TERMINAL], Some(FRONT)),
            Some(TERMINAL)
        );
    }

    #[test]
    fn the_window_in_front_holds_the_dialog_when_no_visible_window_owns_the_console_window() {
        assert_eq!(
            choose(Some(CONSOLE), Some(CONSOLE), &[], Some(FRONT)),
            Some(FRONT)
        );
        assert_eq!(
            choose(Some(CONSOLE), Some(TERMINAL), &[], Some(FRONT)),
            Some(FRONT)
        );
    }

    #[test]
    fn a_hidden_console_window_holds_the_dialog_when_no_window_is_in_front() {
        assert_eq!(
            choose(Some(CONSOLE), Some(CONSOLE), &[], None),
            Some(CONSOLE)
        );
        assert_eq!(
            choose(Some(CONSOLE), Some(TERMINAL), &[], None),
            Some(TERMINAL)
        );
    }

    #[test]
    fn without_a_console_window_the_dialog_opens_over_none() {
        assert_eq!(choose(None, Some(TERMINAL), &[TERMINAL], Some(FRONT)), None);
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_runtime_apartment_tests {
    use super::WindowsRuntimeApartment;
    use crate::security_approval::windows_hello_bindings::{
        RO_INIT_MULTITHREADED, RO_INIT_SINGLETHREADED, RO_INIT_TYPE, RPC_E_CHANGED_MODE,
        RoInitialize, RoUninitialize, S_FALSE, S_OK,
    };
    use lpm_common::LpmError;
    use windows_core::HRESULT;

    /// Runs `test` on a new thread, which starts outside any apartment, and
    /// never alongside another of these tests. When the last apartment in the
    /// process closes, COM tears down process-wide state, and a thread entering
    /// a single-threaded apartment at that moment fails with
    /// ERROR_CANNOT_FIND_WND_CLASS (0x8007057F).
    fn alone_on_fresh_thread(test: impl FnOnce() + Send + 'static) {
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _turn = TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(panic) = std::thread::spawn(test).join() {
            std::panic::resume_unwind(panic);
        }
    }

    fn ro_initialize(mode: RO_INIT_TYPE) -> HRESULT {
        // SAFETY: Each successful call is paired with `ro_uninitialize` on the same thread.
        unsafe { RoInitialize(mode) }
    }

    fn ro_uninitialize() {
        // SAFETY: Paired with a successful `ro_initialize` on this thread.
        unsafe { RoUninitialize() }
    }

    fn enter_apartment() -> WindowsRuntimeApartment {
        WindowsRuntimeApartment::initialize(RPC_E_CHANGED_MODE)
            .unwrap_or_else(|err| panic!("Windows Runtime apartment failed to initialize: {err}"))
    }

    #[test]
    fn first_initialization_on_a_thread_leaves_the_apartment_on_drop() {
        alone_on_fresh_thread(|| {
            let apartment = enter_apartment();
            assert!(apartment.should_uninitialize);
            drop(apartment);

            // A thread still in the multithreaded apartment would get RPC_E_CHANGED_MODE.
            assert_eq!(ro_initialize(RO_INIT_SINGLETHREADED), S_OK);
            ro_uninitialize();
        });
    }

    #[test]
    fn initializing_inside_a_multithreaded_apartment_releases_only_its_own_reference() {
        alone_on_fresh_thread(|| {
            assert_eq!(ro_initialize(RO_INIT_MULTITHREADED), S_OK);

            let apartment = enter_apartment();
            assert!(apartment.should_uninitialize);
            drop(apartment);

            assert_eq!(
                ro_initialize(RO_INIT_SINGLETHREADED),
                RPC_E_CHANGED_MODE,
                "the caller's reference must keep the thread in the multithreaded apartment"
            );
            ro_uninitialize();
            assert_eq!(
                ro_initialize(RO_INIT_SINGLETHREADED),
                S_OK,
                "the approval's S_FALSE reference must have been released"
            );
            ro_uninitialize();
        });
    }

    #[test]
    fn initializing_inside_a_single_threaded_apartment_reuses_it_without_uninitializing() {
        alone_on_fresh_thread(|| {
            assert_eq!(ro_initialize(RO_INIT_SINGLETHREADED), S_OK);

            let apartment = enter_apartment();
            assert!(!apartment.should_uninitialize);
            drop(apartment);

            assert_eq!(
                ro_initialize(RO_INIT_SINGLETHREADED),
                S_FALSE,
                "the caller's single-threaded apartment must survive the approval"
            );
            ro_uninitialize();
            ro_uninitialize();
        });
    }

    #[test]
    fn an_unexpected_initialization_failure_fails_closed_without_leaving_the_callers_apartment() {
        alone_on_fresh_thread(|| {
            assert_eq!(ro_initialize(RO_INIT_SINGLETHREADED), S_OK);

            // With S_OK as the reusable code, the RPC_E_CHANGED_MODE that the
            // single-threaded apartment produces is an unexpected failure.
            let Err(LpmError::NativeApproval(message)) = WindowsRuntimeApartment::initialize(S_OK)
            else {
                panic!("an unexpected RoInitialize failure must fail closed");
            };
            assert!(
                message.starts_with(
                    "native Windows security approval could not initialize Windows Runtime: "
                ),
                "{message}"
            );
            // The system message before the code is localized.
            assert!(message.ends_with("(0x80010106)"), "{message}");

            assert_eq!(
                ro_initialize(RO_INIT_SINGLETHREADED),
                S_FALSE,
                "the caller's single-threaded apartment must survive the failure"
            );
            ro_uninitialize();
            ro_uninitialize();
        });
    }
}

#[cfg(test)]
mod headless_linux_tty_tests {
    use super::{headless_linux_file_key_storage_persisted, should_use_headless_linux_tty_prompt};

    #[test]
    fn headless_tty_prompt_requires_persisted_file_key_storage_no_pkexec_and_interactive_tty() {
        assert!(should_use_headless_linux_tty_prompt(
            true, false, true, false
        ));
        assert!(
            !should_use_headless_linux_tty_prompt(false, false, true, false),
            "must never fall back to TTY without persisted key-storage=file"
        );
        assert!(
            !should_use_headless_linux_tty_prompt(true, true, true, false),
            "must never bypass installed pkexec even when DISPLAY is unset"
        );
        assert!(
            !should_use_headless_linux_tty_prompt(true, false, false, false),
            "non-TTY stdin/stderr must fail closed"
        );
        assert!(
            !should_use_headless_linux_tty_prompt(true, false, true, true),
            "CI/automation mode must fail closed"
        );
    }

    #[test]
    fn persisted_config_file_mode_remains_enabled_when_env_also_sets_file_mode() {
        assert!(headless_linux_file_key_storage_persisted(true, true, false));
        assert!(headless_linux_file_key_storage_persisted(true, false, true));
        assert!(!headless_linux_file_key_storage_persisted(
            true, false, false
        ));
        assert!(!headless_linux_file_key_storage_persisted(
            false, true, true
        ));
    }

    #[test]
    fn headless_linux_error_never_advises_env_only_file_storage() {
        let general = super::linux_native_auth_unavailable_message(false);
        assert!(general.contains("lpm config set key-storage file"));
        assert!(!general.contains("or `LPM_KEY_STORAGE=file`"));

        let env_only = super::linux_native_auth_unavailable_message(true);
        assert!(env_only.contains("LPM_KEY_STORAGE=file"));
        assert!(env_only.contains("alone does not authorize"));
        assert!(env_only.contains("lpm config set key-storage file"));
    }
}
