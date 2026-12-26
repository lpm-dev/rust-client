//! Host platform detection helpers shared across the workspace.
//!
//! `detect_libc()` lives here so the v2 store's `PlatformTuple` keying
//! and the resolver's optional-dep platform filter agree on a single
//! definition of "this host's libc." Duplicating the probe would let
//! the two layers disagree on Alpine and silently materialize a
//! glibc-built native binary even though the store keyed correctly.
//!
//! On Linux the detection probes the host filesystem for the canonical
//! musl / glibc loader paths rather than using `cfg!(target_env)`,
//! because the lpm binary's own libc doesn't have to match the host's
//! libc (a glibc-built lpm running on Alpine would otherwise mis-detect).
//! The probe result is cached in a process-local `OnceLock`.

#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::OnceLock;

/// Serialize Keychain calls while legacy Security.framework probes may
/// temporarily change the process-wide interaction setting.
#[cfg(target_os = "macos")]
pub fn macos_keychain_operation_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The Mach services that serve Data Protection keychain items: secd's,
/// including the shared access group LPM's signed builds use for env values
/// and registry tokens, and securityd_system's. securityd
/// (`com.apple.SecurityServer`) is deliberately absent: it serves the trust
/// settings HTTPS clients list the system roots from, and the file-based
/// keychains it also serves stay closed by the sandbox's file rules. So is
/// trustd, which verifies certificates.
#[cfg(target_os = "macos")]
pub const MACOS_KEYCHAIN_MACH_SERVICES: &[&str] = &[
    "com.apple.securityd.xpc",
    "com.apple.securityd.general",
    "com.apple.security.kcsharing",
    "com.apple.security.octagon",
    "com.apple.securityd.ckks",
    "com.apple.securityd.sos",
    "com.apple.security.escrow-update",
    "com.apple.securityd.aps",
    "com.apple.securityd.systemkeychain",
];

/// A Mach service name LPM's lifecycle-script profile denies while allowing
/// [`MACOS_LIFECYCLE_SANDBOX_MEMBER`], which its broad Mach allowance covers.
/// A deny-by-default profile denies both, and no profile but LPM's answers
/// the pair this way, so a process can tell which sandbox closed its
/// Keychain.
#[cfg(target_os = "macos")]
pub const MACOS_LIFECYCLE_SANDBOX_MARK: &std::ffi::CStr = c"dev.lpm.sandbox.lifecycle";

#[cfg(target_os = "macos")]
pub const MACOS_LIFECYCLE_SANDBOX_MEMBER: &std::ffi::CStr = c"dev.lpm.sandbox.lifecycle.member";

#[cfg(target_os = "macos")]
mod macos_sandbox {
    use std::ffi::{CStr, c_char, c_int};

    /// `SANDBOX_FILTER_GLOBAL_NAME` from `enum sandbox_filter_type`.
    const SANDBOX_FILTER_GLOBAL_NAME: c_int = 2;

    unsafe extern "C" {
        safe static SANDBOX_CHECK_NO_REPORT: c_int;
        fn sandbox_check(pid: libc::pid_t, operation: *const c_char, filter: c_int, ...) -> c_int;
    }

    pub fn mach_lookup_denied(pid: libc::pid_t, name: &CStr) -> Option<bool> {
        // SAFETY: both strings are NUL-terminated and outlive the call; the
        // global-name filter takes exactly one `const char *` variadic argument.
        let result = unsafe {
            sandbox_check(
                pid,
                c"mach-lookup".as_ptr(),
                SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT,
                name.as_ptr(),
            )
        };
        match result {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn is_sandboxed(pid: libc::pid_t) -> bool {
        // SAFETY: a null operation with no filter asks only whether `pid` has
        // a profile, and takes no variadic arguments.
        unsafe { sandbox_check(pid, std::ptr::null(), 0) != 0 }
    }
}

/// `Some(true)` when `pid`'s Seatbelt profile denies looking up the Mach
/// service `name`, `Some(false)` when it allows it, `None` when the check
/// failed.
#[cfg(target_os = "macos")]
pub fn macos_mach_lookup_denied(pid: libc::pid_t, name: &std::ffi::CStr) -> Option<bool> {
    macos_sandbox::mach_lookup_denied(pid, name)
}

/// Which sandbox closes the macOS Keychain to this process.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacosKeychainDenial {
    /// LPM's own lifecycle-script sandbox, as when a package's install
    /// script runs `lpm`.
    LifecycleSandbox,
    /// Another sandbox around this process.
    OtherSandbox,
}

/// Which sandbox, if any, refuses this process the Keychain. Keychain
/// backends use it to turn the resulting `errSecNotAvailable` into an error
/// that says why, rather than one indistinguishable from a session with no
/// keychain.
#[cfg(target_os = "macos")]
pub fn macos_keychain_denial() -> Option<MacosKeychainDenial> {
    // SAFETY: getpid has no preconditions and cannot fail.
    let pid = unsafe { libc::getpid() };
    classify_keychain_denial(|name| macos_sandbox::mach_lookup_denied(pid, name))
}

#[cfg(target_os = "macos")]
fn classify_keychain_denial(
    lookup_denied: impl Fn(&std::ffi::CStr) -> Option<bool>,
) -> Option<MacosKeychainDenial> {
    if lookup_denied(c"com.apple.securityd.xpc") != Some(true) {
        return None;
    }
    let lifecycle = lookup_denied(MACOS_LIFECYCLE_SANDBOX_MARK) == Some(true)
        && lookup_denied(MACOS_LIFECYCLE_SANDBOX_MEMBER) == Some(false);
    Some(if lifecycle {
        MacosKeychainDenial::LifecycleSandbox
    } else {
        MacosKeychainDenial::OtherSandbox
    })
}

/// Detect the running host's libc flavor.
///
/// Returns `Some("musl")` / `Some("glibc")` on Linux when the loader
/// is identifiable, `None` on every other platform and on Linux hosts
/// where neither loader can be probed.
///
/// The returned `&'static str` is one of two compile-time literals
/// (`"musl"` or `"glibc"`), so callers can keep `Option<&'static str>`
/// in cache-line-friendly structs without allocating.
#[cfg(target_os = "linux")]
pub fn detect_libc() -> Option<&'static str> {
    static CACHED: OnceLock<Option<&'static str>> = OnceLock::new();
    *CACHED.get_or_init(|| {
        detect_libc_from_probes(has_glibc_loader(), has_musl_loader(), env_libc_hint())
    })
}

#[cfg(target_os = "linux")]
fn env_libc_hint() -> &'static str {
    if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "glibc"
    } else {
        ""
    }
}

/// Prefer same-architecture glibc when both glibc and musl loaders exist on
/// disk (for example a glibc host with `musl-tools` installed). Pure musl
/// systems (such as Alpine) have no same-arch glibc `libc.so.6`, so they
/// resolve to `"musl"`.
#[cfg(any(target_os = "linux", test))]
fn detect_libc_from_probes(
    has_glibc: bool,
    has_musl: bool,
    compiled_env: &str,
) -> Option<&'static str> {
    if has_glibc {
        return Some("glibc");
    }
    if has_musl {
        return Some("musl");
    }
    match compiled_env {
        "musl" => Some("musl"),
        "glibc" => Some("glibc"),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn detect_libc() -> Option<&'static str> {
    None
}

/// Whether a package `os` restriction can admit Linux: no entries, an
/// exclusion list that does not exclude Linux, or an inclusion list naming it.
pub fn os_may_target_linux<'a>(os: impl IntoIterator<Item = &'a str>) -> bool {
    let mut saw_entry = false;
    let mut saw_exclusion = false;
    let mut excludes_linux = false;
    let mut includes_linux = false;
    for entry in os {
        saw_entry = true;
        saw_exclusion |= entry.starts_with('!');
        excludes_linux |= entry == "!linux";
        includes_linux |= entry == "linux";
    }
    if !saw_entry {
        return true;
    }
    if saw_exclusion {
        return !excludes_linux;
    }
    includes_linux
}

/// Whether a version record may be a Linux native build whose `libc`
/// restriction is missing rather than absent: it restricts `os` or `cpu`, can
/// target Linux, and records no `libc`. npm's abbreviated packument keeps
/// `os` and `cpu` but always drops `libc`, so only the version document or the
/// full packument can say whether such a build is for glibc, musl, or both.
pub fn libc_restriction_may_be_missing<'a>(
    os: impl IntoIterator<Item = &'a str>,
    cpu_declared: bool,
    libc_declared: bool,
) -> bool {
    if libc_declared {
        return false;
    }
    let mut os = os.into_iter().peekable();
    let os_declared = os.peek().is_some();
    (os_declared || cpu_declared) && os_may_target_linux(os)
}

#[cfg(target_os = "linux")]
fn musl_loader_candidates() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    {
        &["/lib/ld-musl-x86_64.so.1"]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &["/lib/ld-musl-aarch64.so.1"]
    }
    #[cfg(target_arch = "arm")]
    {
        &["/lib/ld-musl-armhf.so.1", "/lib/ld-musl-arm.so.1"]
    }
    #[cfg(target_arch = "x86")]
    {
        &["/lib/ld-musl-i386.so.1"]
    }
    #[cfg(target_arch = "riscv64")]
    {
        &["/lib/ld-musl-riscv64.so.1"]
    }
    #[cfg(target_arch = "loongarch64")]
    {
        &["/lib/ld-musl-loongarch64.so.1"]
    }
    #[cfg(target_arch = "s390x")]
    {
        &["/lib/ld-musl-s390x.so.1"]
    }
    #[cfg(target_arch = "powerpc64")]
    {
        &[
            "/lib/ld-musl-powerpc64le.so.1",
            "/lib/ld-musl-powerpc64.so.1",
        ]
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "powerpc64"
    )))]
    {
        &[]
    }
}

#[cfg(target_os = "linux")]
fn has_musl_loader() -> bool {
    musl_loader_candidates()
        .iter()
        .any(|p| Path::new(p).exists())
}

/// Whether Rosetta translates this process: an x86_64 build of LPM on an
/// arm64 Mac. Its children run the x86_64 slice of universal tools but arm64
/// tools natively, so their output matches neither an Intel Mac's nor a
/// native arm64 run's.
#[cfg(target_os = "macos")]
pub fn translated_by_rosetta() -> bool {
    static TRANSLATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRANSLATED.get_or_init(|| {
        let mut translated: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>();
        // SAFETY: the name is NUL-terminated, and `translated` and `size`
        // describe a writable buffer of the size passed.
        let status = unsafe {
            libc::sysctlbyname(
                c"sysctl.proc_translated".as_ptr(),
                (&raw mut translated).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        status == 0 && translated == 1
    })
}

/// Whether `path` has the shape of an Apple developer directory: an Xcode
/// bundle's `Contents/Developer`, or the Command Line Tools.
#[cfg(target_os = "macos")]
fn is_developer_dir_shape(path: &Path) -> bool {
    let in_xcode = path.ends_with("Contents/Developer")
        && path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::extension)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("app"));
    in_xcode || path == Path::new("/Library/Developer/CommandLineTools")
}

/// `path` resolved as an Apple developer directory, the way `xcrun` reads
/// `DEVELOPER_DIR`: an absolute path to an Xcode bundle, its
/// `Contents/Developer`, or the Command Line Tools, links followed. `None`
/// for anything else, or a path that doesn't resolve to a directory.
#[cfg(target_os = "macos")]
pub fn macos_developer_dir(path: &Path) -> Option<std::path::PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let resolved = path.canonicalize().ok()?;
    let resolved = if resolved
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
    {
        resolved.join("Contents/Developer").canonicalize().ok()?
    } else {
        resolved
    };
    (resolved.is_dir() && is_developer_dir_shape(&resolved)).then_some(resolved)
}

/// The links `xcode-select --switch` writes, in the order Apple's tools
/// read them.
#[cfg(target_os = "macos")]
const SELECTION_LINKS: [&str; 2] = ["/var/select/developer_dir", "/var/db/xcode_select_link"];

/// The Apple developer directory `xcode-select` reports, resolved as
/// [`macos_developer_dir`] does, without this process's `DEVELOPER_DIR`.
#[cfg(target_os = "macos")]
pub fn macos_selected_developer_dir() -> Option<std::path::PathBuf> {
    macos_system_developer_dir()
        .as_deref()
        .and_then(macos_developer_dir)
}

/// The developer directory Apple's tools use without `DEVELOPER_DIR`, as
/// they find it: the first selection link whose target is a directory,
/// otherwise what `xcode-select --print-path` reports. Apple skips a link to
/// a moved or deleted Xcode and falls back to Xcode or the Command Line
/// Tools at their default paths. `None` when it finds none.
///
/// It reads the links each time, so a long-running process sees a switch;
/// only a Mac with no usable link asks `xcode-select`, once.
#[cfg(target_os = "macos")]
pub fn macos_system_developer_dir() -> Option<std::path::PathBuf> {
    system_developer_dir(
        SELECTION_LINKS
            .iter()
            .filter_map(|link| std::fs::read_link(link).ok()),
        printed_developer_dir,
    )
}

#[cfg(target_os = "macos")]
fn system_developer_dir(
    link_targets: impl IntoIterator<Item = std::path::PathBuf>,
    printed: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    link_targets
        .into_iter()
        .find(|target| target.is_absolute() && target.is_dir())
        .or_else(|| printed().filter(|directory| directory.is_dir()))
}

/// The developer directory `xcode-select --print-path` reports, asked once
/// per process. Printing the path opens no installer.
#[cfg(target_os = "macos")]
fn printed_developer_dir() -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;

    static PRINTED: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
    PRINTED
        .get_or_init(|| {
            let output = std::process::Command::new("/usr/bin/xcode-select")
                .arg("--print-path")
                .env_clear()
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .ok()?;
            let printed = Path::new(std::ffi::OsStr::from_bytes(output.stdout.trim_ascii_end()));
            (output.status.success() && printed.is_absolute()).then(|| printed.to_path_buf())
        })
        .clone()
}

/// Copies the user's `xcrun` lookup cache into `directory`, where a
/// lifecycle script's own cache lives, so the script's first lookups don't
/// each ask Xcode's `xcodebuild`, which takes most of a second. The copy is
/// the script's own: what it writes there never reaches the user's cache or
/// another script's. Does nothing when the user has no cache.
#[cfg(target_os = "macos")]
pub fn macos_seed_xcrun_cache(directory: &Path) {
    use std::os::unix::ffi::OsStrExt as _;

    let mut buffer = [0_u8; 1024];
    // SAFETY: `buffer` is writable for its whole length, which is passed.
    let length = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    let Some(temporary) = buffer
        .get(..length.saturating_sub(1))
        .filter(|_| length > 1)
    else {
        return;
    };
    let source = Path::new(std::ffi::OsStr::from_bytes(temporary)).join("xcrun_db");
    let _ = copy_private_regular_file(&source, &directory.join("xcrun_db"), XCRUN_CACHE_LIMIT);
}

/// The largest `xcrun` cache copied into a script's folder. A real one holds
/// a few dozen kilobytes.
#[cfg(target_os = "macos")]
const XCRUN_CACHE_LIMIT: u64 = 1024 * 1024;

/// Copies `source` to `destination`, owner-only, when `source` is a regular
/// file of at most `limit` bytes that the current user owns and that has one
/// link, opened without following a link, and `destination` doesn't exist.
/// A diagnostic script can write the user's temporary folder, so LPM must
/// not copy a file it points there into a later script's reach.
#[cfg(target_os = "macos")]
fn copy_private_regular_file(source: &Path, destination: &Path, limit: u64) -> std::io::Result<()> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source)?;
    let metadata = file.metadata()?;
    // SAFETY: getuid has no preconditions and only returns the real user ID.
    let user = unsafe { libc::getuid() };
    if !metadata.is_file()
        || metadata.uid() != user
        || metadata.nlink() != 1
        || metadata.len() > limit
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a private regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the file grew past its limit",
        ));
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(destination)?
        .write_all(&bytes)
}

/// Whether Rosetta translates this process. Only macOS has Rosetta.
#[cfg(not(target_os = "macos"))]
pub fn translated_by_rosetta() -> bool {
    false
}

/// The Windows system directory, normally `C:\Windows\System32`.
///
/// Asked of Windows itself rather than read from `SystemRoot` or found
/// on `PATH`, so a program LPM starts from here (such as `cmd.exe`) can't
/// be swapped through the environment or the working directory.
#[cfg(windows)]
pub fn windows_system_directory() -> std::io::Result<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buffer = vec![0_u16; 260];
    loop {
        let capacity = u32::try_from(buffer.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Windows system directory path is too long",
            )
        })?;
        // SAFETY: `buffer` is writable for `capacity` UTF-16 units for the
        // duration of this synchronous call.
        let written = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), capacity) } as usize;
        if written == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if written < buffer.len() {
            buffer.truncate(written);
            return Ok(std::path::PathBuf::from(OsString::from_wide(&buffer)));
        }
        buffer.resize(written + 1, 0);
    }
}

#[cfg(target_os = "linux")]
fn glibc_loader_candidates() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    {
        &[
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/ld-linux-x86-64.so.2",
            "/lib64/libc.so.6",
            "/usr/lib64/libc.so.6",
            "/lib/libc.so.6",
        ]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[
            "/lib/aarch64-linux-gnu/libc.so.6",
            "/lib/ld-linux-aarch64.so.1",
            "/lib64/libc.so.6",
            "/usr/lib64/libc.so.6",
            "/lib/libc.so.6",
        ]
    }
    #[cfg(target_arch = "arm")]
    {
        &[
            "/lib/arm-linux-gnueabihf/libc.so.6",
            "/lib/arm-linux-gnueabi/libc.so.6",
            "/lib/ld-linux-armhf.so.3",
            "/lib/libc.so.6",
        ]
    }
    #[cfg(target_arch = "x86")]
    {
        &[
            "/lib/i386-linux-gnu/libc.so.6",
            "/lib/ld-linux.so.2",
            "/lib/libc.so.6",
        ]
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "x86"
    )))]
    {
        &["/lib64/libc.so.6", "/usr/lib64/libc.so.6", "/lib/libc.so.6"]
    }
}

/// Whether `path` points to a real glibc shared library/loader rather than an
/// Alpine compatibility shim (`libc6-compat` / `gcompat` symlinking `libc.so.6`
/// or `ld-linux-*.so.*` to `ld-musl-*.so.1` or `libgcompat.so.*`).
#[cfg(any(target_os = "linux", all(test, unix)))]
fn is_genuine_glibc_loader_path(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    let resolved = std::fs::canonicalize(path)
        .or_else(|_| std::fs::read_link(path))
        .unwrap_or_else(|_| path.to_path_buf());
    let lowered = resolved.to_string_lossy().to_ascii_lowercase();
    !lowered.contains("musl") && !lowered.contains("gcompat")
}

#[cfg(target_os = "linux")]
fn has_glibc_loader() -> bool {
    glibc_loader_candidates()
        .iter()
        .any(|p| is_genuine_glibc_loader_path(Path::new(p)))
}

#[cfg(test)]
mod tests {

    #[cfg(unix)]
    #[test]
    fn glibc_loader_probe_rejects_alpine_musl_and_gcompat_compat_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let musl_loader = dir.path().join("ld-musl-x86_64.so.1");
        let gcompat_lib = dir.path().join("libgcompat.so.0");
        let real_glibc = dir.path().join("libc-2.39.so");
        std::fs::write(&musl_loader, b"").unwrap();
        std::fs::write(&gcompat_lib, b"").unwrap();
        std::fs::write(&real_glibc, b"").unwrap();

        let musl_compat_link = dir.path().join("libc.so.6");
        std::os::unix::fs::symlink(&musl_loader, &musl_compat_link).unwrap();
        assert!(
            !super::is_genuine_glibc_loader_path(&musl_compat_link),
            "Alpine libc6-compat symlink to ld-musl must not be misdetected as glibc"
        );

        let gcompat_link = dir.path().join("ld-linux-x86-64.so.2");
        std::os::unix::fs::symlink(&gcompat_lib, &gcompat_link).unwrap();
        assert!(
            !super::is_genuine_glibc_loader_path(&gcompat_link),
            "gcompat symlink must not be misdetected as glibc"
        );

        let real_link = dir.path().join("real-libc.so.6");
        std::os::unix::fs::symlink(&real_glibc, &real_link).unwrap();
        assert!(super::is_genuine_glibc_loader_path(&real_link));
    }

    /// A copy of the user's `xcrun` cache is made only from a regular file
    /// the user owns, read without following a link, and into a name that
    /// doesn't exist yet, so a script that could write the cache's folder,
    /// as a diagnostic run can, can't have LPM copy another file to it.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_xcrun_cache_seed_copies_only_a_private_regular_file() {
        let folder = tempfile::tempdir().unwrap();
        let protected = folder.path().join("protected");
        std::fs::write(&protected, "not for scripts").unwrap();
        let cache = folder.path().join("xcrun_db");
        std::fs::write(&cache, "cache").unwrap();
        let copy = |source: &Path, name: &str| {
            let destination = folder.path().join(name);
            let result = super::copy_private_regular_file(source, &destination, 1024);
            (result.is_ok(), std::fs::read(&destination).ok())
        };

        assert_eq!(copy(&cache, "copied"), (true, Some(b"cache".to_vec())));
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(folder.path().join("copied"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let link = folder.path().join("link");
        std::os::unix::fs::symlink(&protected, &link).unwrap();
        assert_eq!(copy(&link, "from-link"), (false, None));

        let hard_link = folder.path().join("hard-link");
        std::fs::hard_link(&protected, &hard_link).unwrap();
        assert_eq!(copy(&hard_link, "from-hard-link"), (false, None));

        std::fs::write(folder.path().join("large"), vec![0_u8; 2048]).unwrap();
        assert_eq!(
            copy(&folder.path().join("large"), "from-large"),
            (false, None)
        );

        std::os::unix::fs::symlink(&protected, folder.path().join("planted")).unwrap();
        assert!(
            super::copy_private_regular_file(&cache, &folder.path().join("planted"), 1024).is_err()
        );
        assert_eq!(std::fs::read(&protected).unwrap(), b"not for scripts");
    }

    #[cfg(target_os = "macos")]
    use std::path::Path;
    #[cfg(target_os = "macos")]
    #[test]
    fn a_developer_directory_is_an_xcode_bundles_or_the_command_line_tools() {
        let root = tempfile::tempdir().unwrap();
        let developer = root.path().join("Xcode-beta.app/Contents/Developer");
        std::fs::create_dir_all(&developer).unwrap();
        let resolved = developer.canonicalize().unwrap();
        assert_eq!(
            super::macos_developer_dir(&developer),
            Some(resolved.clone())
        );
        assert_eq!(
            super::macos_developer_dir(&root.path().join("Xcode-beta.app")),
            Some(resolved.clone()),
            "an Xcode bundle names its developer directory"
        );
        let link = root.path().join("current-xcode");
        std::os::unix::fs::symlink(root.path().join("Xcode-beta.app"), &link).unwrap();
        assert_eq!(
            super::macos_developer_dir(&link),
            Some(resolved),
            "a link to an Xcode bundle names its developer directory, as xcrun reads it"
        );
        let impostor = root.path().join("tools/Contents/Developer");
        std::fs::create_dir_all(&impostor).unwrap();
        assert_eq!(super::macos_developer_dir(&impostor), None);
        assert_eq!(super::macos_developer_dir(root.path()), None);
        assert_eq!(
            super::macos_developer_dir(&root.path().join("Missing.app")),
            None
        );
        let file = root.path().join("File.app/Contents/Developer");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "").unwrap();
        assert_eq!(
            super::macos_developer_dir(&file),
            None,
            "a file isn't a directory"
        );
        assert_eq!(
            super::macos_developer_dir(Path::new("Xcode.app/Contents/Developer")),
            None,
            "xcrun takes only an absolute path"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_system_developer_directory_skips_a_link_to_a_deleted_xcode_as_apple_does() {
        let root = tempfile::tempdir().unwrap();
        let developer = root.path().join("Xcode.app/Contents/Developer");
        std::fs::create_dir_all(&developer).unwrap();
        let fallback = root.path().join("CommandLineTools");
        std::fs::create_dir_all(&fallback).unwrap();
        let gone = root.path().join("Moved.app/Contents/Developer");
        let unreached = || -> Option<std::path::PathBuf> {
            panic!("a usable selection link answers without asking xcode-select")
        };

        assert_eq!(
            super::system_developer_dir([developer.clone()], unreached),
            Some(developer.clone())
        );
        assert_eq!(
            super::system_developer_dir([gone.clone(), developer.clone()], unreached),
            Some(developer),
            "a link to a missing directory is skipped for the next"
        );
        assert_eq!(
            super::system_developer_dir([gone.clone()], || Some(fallback.clone())),
            Some(fallback),
            "with every link broken, xcode-select's fallback answers"
        );
        assert_eq!(
            super::system_developer_dir([gone.clone()], || None),
            None,
            "with no fallback, nothing is selected"
        );
        assert_eq!(
            super::system_developer_dir([gone.clone()], || Some(gone.clone())),
            None,
            "a printed path that doesn't exist is no developer directory"
        );
        assert_eq!(
            super::system_developer_dir(
                [std::path::PathBuf::from("Xcode.app/Contents/Developer")],
                || { None }
            ),
            None,
            "a relative link target is no selection"
        );
        let no_tools = root.path().join("Empty.app/Contents/Developer");
        std::fs::create_dir_all(&no_tools).unwrap();
        assert_eq!(
            super::system_developer_dir([no_tools.clone()], unreached),
            Some(no_tools),
            "Apple uses a linked directory even when it holds no tools"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_command_line_tools_and_xcode_bundles_of_any_case_are_developer_directories() {
        assert!(super::is_developer_dir_shape(Path::new(
            "/Library/Developer/CommandLineTools"
        )));
        assert!(super::is_developer_dir_shape(Path::new(
            "/Applications/Xcode.APP/Contents/Developer"
        )));
        assert!(!super::is_developer_dir_shape(Path::new(
            "/Library/Developer/CommandLineTools/usr"
        )));
        assert!(!super::is_developer_dir_shape(Path::new(
            "/Contents/Developer"
        )));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_scripts_xcrun_cache_starts_as_a_copy_of_the_users() {
        let directory = tempfile::tempdir().unwrap();
        super::macos_seed_xcrun_cache(directory.path());
        let mut buffer = [0_u8; 1024];
        // SAFETY: `buffer` is writable for its whole length, which is passed.
        let length = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        let users = Path::new(std::str::from_utf8(&buffer[..length - 1]).unwrap()).join("xcrun_db");
        let copied = directory.path().join("xcrun_db");
        match std::fs::read(&users) {
            Ok(contents) => assert_eq!(std::fs::read(&copied).unwrap(), contents),
            Err(_) => assert!(!copied.exists(), "nothing to copy, nothing copied"),
        }
    }

    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn a_process_outside_any_sandbox_is_not_reported_as_keychain_denied() {
        // SAFETY: getpid has no preconditions and cannot fail.
        if macos_sandbox::is_sandboxed(unsafe { libc::getpid() }) {
            return;
        }
        assert_eq!(macos_keychain_denial(), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_keychain_refusal_is_put_down_to_lpms_sandbox_only_when_its_mark_answers() {
        fn classify(denied: &[&std::ffi::CStr]) -> Option<MacosKeychainDenial> {
            classify_keychain_denial(|name| Some(denied.contains(&name)))
        }
        let securityd: &std::ffi::CStr = c"com.apple.securityd.xpc";
        assert_eq!(
            classify(&[securityd, MACOS_LIFECYCLE_SANDBOX_MARK]),
            Some(MacosKeychainDenial::LifecycleSandbox)
        );
        assert_eq!(
            classify(&[
                securityd,
                MACOS_LIFECYCLE_SANDBOX_MARK,
                MACOS_LIFECYCLE_SANDBOX_MEMBER
            ]),
            Some(MacosKeychainDenial::OtherSandbox),
            "a deny-by-default profile denies the mark's sibling too"
        );
        assert_eq!(
            classify(&[securityd]),
            Some(MacosKeychainDenial::OtherSandbox)
        );
        assert_eq!(classify(&[]), None);
    }

    /// Every service the system's secd and securityd_system launch
    /// definitions advertise must be on the list, so a macOS release that
    /// adds one can't reopen the Keychain to lifecycle scripts unnoticed.
    #[cfg(target_os = "macos")]
    #[test]
    fn every_data_protection_keychain_service_this_macos_advertises_is_listed() {
        for plist in [
            "/System/Library/LaunchAgents/com.apple.secd.plist",
            "/System/Library/LaunchDaemons/com.apple.securityd.system.plist",
        ] {
            let output = std::process::Command::new("/usr/bin/plutil")
                .args(["-extract", "MachServices", "json", "-o", "-", plist])
                .output()
                .unwrap();
            assert!(output.status.success(), "{plist}: {output:?}");
            let services: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&output.stdout).unwrap();
            assert!(!services.is_empty(), "{plist} advertises no services");
            for service in services.keys() {
                assert!(
                    MACOS_KEYCHAIN_MACH_SERVICES.contains(&service.as_str()),
                    "{plist} advertises {service}, which lifecycle scripts can still reach"
                );
            }
        }
    }

    #[test]
    fn only_an_x86_64_build_on_macos_can_be_translated_by_rosetta() {
        if !(cfg!(target_os = "macos") && std::env::consts::ARCH == "x86_64") {
            assert!(!translated_by_rosetta());
        }
    }

    #[test]
    fn detect_libc_is_consistent_with_target_os() {
        let probed = detect_libc();
        if cfg!(target_os = "linux") {
            if let Some(libc) = probed {
                assert!(
                    libc == "musl" || libc == "glibc",
                    "linux libc must be musl or glibc, got {libc:?}"
                );
            }
        } else {
            assert!(probed.is_none(), "non-linux host must return None");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_system_directory_is_the_absolute_directory_holding_cmd_exe() {
        let system = windows_system_directory().unwrap();
        assert!(system.is_absolute(), "{}", system.display());
        assert!(system.join("cmd.exe").is_file(), "{}", system.display());
    }

    #[test]
    fn detect_libc_is_cached() {
        // OnceLock memoization: two calls return the same value, and on
        // Linux the probe never flips between callers within a process.
        let first = detect_libc();
        let second = detect_libc();
        assert_eq!(first, second);
    }

    #[test]
    fn detect_libc_prefers_glibc_over_coinstalled_musl_tools_and_keeps_pure_musl() {
        assert_eq!(detect_libc_from_probes(true, false, "glibc"), Some("glibc"));
        assert_eq!(detect_libc_from_probes(true, true, "glibc"), Some("glibc"));
        assert_eq!(detect_libc_from_probes(true, true, "musl"), Some("glibc"));
        assert_eq!(detect_libc_from_probes(false, true, "musl"), Some("musl"));
        assert_eq!(detect_libc_from_probes(false, true, "glibc"), Some("musl"));
        assert_eq!(
            detect_libc_from_probes(false, false, "glibc"),
            Some("glibc")
        );
        assert_eq!(detect_libc_from_probes(false, false, "musl"), Some("musl"));
        assert_eq!(detect_libc_from_probes(false, false, ""), None);
    }

    #[test]
    fn os_may_target_linux_reads_inclusion_and_exclusion_lists() {
        assert!(os_may_target_linux([]));
        assert!(os_may_target_linux(["linux"]));
        assert!(os_may_target_linux(["darwin", "linux"]));
        assert!(os_may_target_linux(["!win32"]));
        assert!(!os_may_target_linux(["darwin"]));
        assert!(!os_may_target_linux(["!linux"]));
        assert!(!os_may_target_linux(["!win32", "!linux"]));
    }

    #[test]
    fn libc_restriction_may_be_missing_only_for_restricted_linux_capable_records_without_libc() {
        assert!(libc_restriction_may_be_missing(["linux"], false, false));
        assert!(libc_restriction_may_be_missing([], true, false));
        assert!(libc_restriction_may_be_missing(["!win32"], true, false));
        assert!(!libc_restriction_may_be_missing([], false, false));
        assert!(!libc_restriction_may_be_missing(["linux"], true, true));
        assert!(!libc_restriction_may_be_missing(["darwin"], true, false));
        assert!(!libc_restriction_may_be_missing(["!linux"], true, false));
    }

    #[tokio::test]
    async fn scoped_target_platform_overrides_effective_platform_for_async_and_sync_contexts() {
        let override_target = TargetPlatform::new("darwin", "x64", None);
        let inside = scope_target_platform(override_target, async {
            assert_eq!(TargetPlatform::effective(), override_target);
            assert_eq!(current_scoped_target_platform(), Some(override_target));
            TargetPlatform::effective()
        })
        .await;
        assert_eq!(inside, override_target);
        assert_eq!(current_scoped_target_platform(), None);

        let sync_target = TargetPlatform::new("linux", "x64", Some("musl"));
        let sync_inside = with_sync_target_platform(sync_target, || {
            assert_eq!(current_scoped_target_platform(), Some(sync_target));
            TargetPlatform::effective()
        });
        assert_eq!(sync_inside, sync_target);
        assert_eq!(current_scoped_target_platform(), None);
    }
}

/// npm-vocabulary target platform `(os, cpu, libc)` for optional-dependency
/// filtering, virtual-store keying, and install-state invalidation.
///
/// Defaults to the running host, but install flows scope it to the active Node
/// binary's header architecture and libc so cross-architecture (e.g. x64 Node
/// under Rosetta on arm64 macOS) and cross-libc (e.g. musl Node on glibc Linux)
/// projects resolve and materialize matching native packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TargetPlatform {
    pub os: &'static str,
    pub cpu: &'static str,
    pub libc: Option<&'static str>,
}

impl TargetPlatform {
    /// Construct a target platform tuple.
    #[inline]
    pub const fn new(os: &'static str, cpu: &'static str, libc: Option<&'static str>) -> Self {
        Self { os, cpu, libc }
    }

    /// The running LPM binary's host platform tuple.
    #[inline]
    pub fn host() -> Self {
        Self {
            os: host_npm_os(),
            cpu: host_npm_cpu(),
            libc: detect_libc(),
        }
    }

    /// The active scoped target platform if set, else [`Self::host`].
    #[inline]
    pub fn effective() -> Self {
        current_scoped_target_platform().unwrap_or_else(Self::host)
    }
}

/// Map a Rust `std::env::consts::ARCH` or ELF/Mach-O/PE arch name to its npm `cpu` vocabulary.
pub fn rust_arch_to_npm_cpu(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" | "x64" => Some("x64"),
        "aarch64" | "arm64" => Some("arm64"),
        "x86" | "ia32" => Some("ia32"),
        "arm" => Some("arm"),
        "riscv64" => Some("riscv64"),
        "powerpc64" | "ppc64" => Some("ppc64"),
        "s390x" => Some("s390x"),
        "loongarch64" | "loong64" => Some("loong64"),
        _ => None,
    }
}

/// npm OS name for the host binary.
#[inline]
pub const fn host_npm_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "win32"
    } else if cfg!(target_os = "freebsd") {
        "freebsd"
    } else {
        std::env::consts::OS
    }
}

/// npm CPU name for the host binary.
#[inline]
pub const fn host_npm_cpu() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else if cfg!(target_arch = "x86") {
        "ia32"
    } else {
        std::env::consts::ARCH
    }
}

tokio::task_local! {
    static SCOPED_TARGET_PLATFORM: TargetPlatform;
}

std::thread_local! {
    static SYNC_TARGET_PLATFORM: std::cell::Cell<Option<TargetPlatform>> = const { std::cell::Cell::new(None) };
}

/// Current scoped target platform, if a sync or async scope is active.
/// Sync scopes take precedence over an enclosing async task-local so
/// `with_sync_target_platform` inside a scoped task overrides cleanly.
#[inline]
pub fn current_scoped_target_platform() -> Option<TargetPlatform> {
    if let Some(target) = SYNC_TARGET_PLATFORM.with(std::cell::Cell::get) {
        return Some(target);
    }
    SCOPED_TARGET_PLATFORM.try_with(|target| *target).ok()
}

/// Scope `target` as the effective [`TargetPlatform`] for the duration of `fut`.
pub async fn scope_target_platform<F: std::future::Future>(
    target: TargetPlatform,
    fut: F,
) -> F::Output {
    SCOPED_TARGET_PLATFORM.scope(target, fut).await
}

struct SyncTargetPlatformGuard(Option<TargetPlatform>);

impl Drop for SyncTargetPlatformGuard {
    fn drop(&mut self) {
        SYNC_TARGET_PLATFORM.with(|cell| cell.set(self.0));
    }
}

/// Scope `target` as the effective [`TargetPlatform`] for a synchronous closure
/// (including `spawn_blocking` and sync fast-lane checks).
pub fn with_sync_target_platform<R>(target: TargetPlatform, f: impl FnOnce() -> R) -> R {
    let previous = SYNC_TARGET_PLATFORM.with(|cell| cell.replace(Some(target)));
    let _guard = SyncTargetPlatformGuard(previous);
    f()
}
