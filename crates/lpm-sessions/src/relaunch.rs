//! Validated detached relaunch for recently stopped `lpm dev` / `lpm run`
//! sessions triggered from the macOS menu bar popover.

use crate::private_dir::ensure_private_directory;
use lpm_common::LpmRoot;
use lpm_runner::dev_session::{RelaunchSpec, SESSION_LOG_FILE_ENV, is_safe_session_log_filename};
use std::ffi::{CString, OsString};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_RELAUNCH_LOG_FILES: usize = 20;
const MAX_SESSION_LOG_READ_BYTES: u64 = 64 * 1024;
const LOGIN_PATH_TIMEOUT: Duration = Duration::from_secs(2);
const LOGIN_PATH_RESOLVED_TTL: Duration = Duration::from_secs(300);
const LOGIN_PATH_RETRY_COOLDOWN: Duration = Duration::from_secs(60);
const LOGIN_PATH_MAX_OUTPUT: usize = 64 * 1024;
const EARLY_EXIT_CHECK_DELAY: Duration = Duration::from_millis(150);
const PATH_START_MARKER: &str = "__LPM_PATH_START__";
const PATH_END_MARKER: &str = "__LPM_PATH_END__";
const DEFAULT_SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

enum CachedPathProbe {
    Resolved {
        value: String,
        probed_at: Instant,
        retry_after: Option<Instant>,
    },
    Fallback {
        value: String,
        failed_at: Instant,
    },
}

static CACHED_LOGIN_PATH: Mutex<Option<CachedPathProbe>> = Mutex::new(None);

/// Outcome of the initial detached launch probe window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaunchSpawnOutcome {
    /// The child is still running; the background reaper thread will invoke
    /// `on_exit` when it terminates.
    Running {
        child_pid: u32,
        log_path: Option<PathBuf>,
    },
    /// The child exited cleanly during the early probe window (`on_exit` is
    /// not invoked).
    ExitedCleanly { log_path: Option<PathBuf> },
    /// The child exited with a failure status during the early probe window
    /// (`on_exit` is not invoked), preserving any captured log file path.
    FailedImmediate {
        exit_code: Option<i32>,
        log_path: Option<PathBuf>,
        message: String,
    },
}

/// Validates that a typed [`RelaunchSpec`] contains safe, non-flag identifiers
/// and can be faithfully reproduced without dropping custom arguments.
pub fn validate_relaunch_spec(spec: &RelaunchSpec) -> Result<(), String> {
    if !spec.can_relaunch() {
        return Err(
            "Cannot restart from the menu because the original command had custom arguments."
                .to_string(),
        );
    }
    if let Some(env) = spec.environment() {
        validate_identifier(env, "environment name", true)?;
    }
    match spec {
        RelaunchSpec::Dev {
            services, flags, ..
        } => {
            for service in services {
                validate_identifier(service, "service name", true)?;
            }
            if flags.port == Some(0) {
                return Err("Invalid port.".to_string());
            }
            if flags.inspect_port == Some(0) {
                return Err("Invalid inspector port.".to_string());
            }
            if let Some(host) = &flags.host {
                validate_identifier(host, "host", true)?;
            }
            if let Some(domain) = &flags.tunnel_domain {
                validate_identifier(domain, "tunnel domain", true)?;
            }
        }
        RelaunchSpec::RunScript { script, .. } => {
            validate_identifier(script, "script name", false)?;
        }
    }
    Ok(())
}

fn validate_identifier(value: &str, label: &str, reject_whitespace: bool) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_IDENTIFIER_LEN {
        return Err(format!("Invalid {label}."));
    }
    if value.starts_with('-') {
        return Err(format!("Invalid {label}."));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("Invalid {label}."));
    }
    if reject_whitespace
        && value
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(format!("Invalid {label}."));
    }
    Ok(())
}

/// Builds the exact `lpm` CLI argument vector for `spec`.
///
/// Detached relaunches default to `--no-tunnel` unless the original session
/// ran with a tunnel, and only pass `--tunnel` explicitly when the original
/// launch passed `--tunnel`/`--domain` (so removing a configured `lpm.json`
/// domain stops opening a tunnel on restart).
pub fn build_relaunch_args(spec: &RelaunchSpec) -> Result<Vec<String>, String> {
    validate_relaunch_spec(spec)?;
    match spec {
        RelaunchSpec::Dev {
            environment,
            services,
            flags,
        } => {
            let mut args = vec!["dev".to_string(), "--no-open".to_string()];
            if !flags.tunnel {
                args.push("--no-tunnel".to_string());
            } else {
                if flags.tunnel_explicit {
                    args.push("--tunnel".to_string());
                }
                if flags.tunnel_auth {
                    args.push("--tunnel-auth".to_string());
                }
                if let Some(domain) = &flags.tunnel_domain {
                    args.push("--domain".to_string());
                    args.push(domain.clone());
                }
                if flags.no_inspect {
                    args.push("--no-inspect".to_string());
                } else if let Some(inspect_port) = flags.inspect_port {
                    args.push("--inspect-port".to_string());
                    args.push(inspect_port.to_string());
                }
            }
            if flags.no_https {
                args.push("--no-https".to_string());
            } else if flags.https_explicit {
                args.push("--https".to_string());
            }
            if flags.network {
                args.push("--network".to_string());
            }
            if flags.scrub_env {
                args.push("--scrub-env".to_string());
            }
            if flags.no_install {
                args.push("--no-install".to_string());
            }
            if flags.no_verify_deps {
                args.push("--no-verify-deps".to_string());
            }
            if flags.no_env_check {
                args.push("--no-env-check".to_string());
            }
            if let Some(port) = flags.port {
                args.push("--port".to_string());
                args.push(port.to_string());
            }
            if let Some(host) = &flags.host {
                args.push("--host".to_string());
                args.push(host.clone());
            }
            if let Some(env) = environment {
                args.push("--env".to_string());
                args.push(env.clone());
            }
            for service in services {
                args.push(service.clone());
            }
            Ok(args)
        }
        RelaunchSpec::RunScript {
            script,
            environment,
            scrub_env,
            no_env_check,
            no_verify_deps,
            ..
        } => {
            let mut args = vec!["run".to_string()];
            if let Some(env) = environment {
                args.push("--env".to_string());
                args.push(env.clone());
            }
            if *scrub_env {
                args.push("--scrub-env".to_string());
            }
            if *no_env_check {
                args.push("--no-env-check".to_string());
            }
            if *no_verify_deps {
                args.push("--no-verify-deps".to_string());
            }
            args.push(script.clone());
            Ok(args)
        }
    }
}

fn paths_match_allowing_macos_private(recorded: &Path, resolved: &Path) -> bool {
    if recorded == resolved {
        return true;
    }
    let strip_private = |p: &Path| -> PathBuf {
        if let Ok(rest) = p.strip_prefix("/private")
            && (rest.starts_with("var") || rest.starts_with("tmp") || rest.starts_with("etc"))
        {
            Path::new("/").join(rest)
        } else {
            p.to_path_buf()
        }
    };
    strip_private(recorded) == strip_private(resolved)
}

fn open_validated_project_dir(project_dir: &Path) -> Result<(PathBuf, OwnedFd), String> {
    if !project_dir.is_absolute() {
        return Err("Refusing to start a session in a relative project path.".to_string());
    }
    let c_path = CString::new(project_dir.as_os_str().as_bytes())
        .map_err(|_| "The project path contains an invalid NUL byte.".to_string())?;
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::ELOOP) => {
                "Refusing to start a session through a symlinked project folder.".to_string()
            }
            Some(libc::ENOTDIR) => "The project path is not a directory.".to_string(),
            Some(libc::ENOENT) => "The project folder no longer exists.".to_string(),
            _ => "The project folder is no longer accessible.".to_string(),
        });
    }
    // SAFETY: `raw_fd` is a newly opened, valid file descriptor owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err("The project folder is no longer accessible.".to_string());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err("The project path is not a directory.".to_string());
    }
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid {
        return Err("Refusing to start a session in a folder owned by another user.".to_string());
    }
    if (st.st_mode & 0o002) != 0 {
        return Err("Refusing to start a session in a world-writable folder.".to_string());
    }

    let mut path_buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `F_GETPATH` writes a NUL-terminated path into `path_buf` of size `PATH_MAX`.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPATH, path_buf.as_mut_ptr()) } != 0 {
        return Err("Could not verify the project folder path.".to_string());
    }
    let nul_pos = path_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_buf.len());
    path_buf.truncate(nul_pos);
    let resolved = PathBuf::from(OsString::from_vec(path_buf));
    if !paths_match_allowing_macos_private(project_dir, &resolved) {
        return Err(
            "Refusing to start a session because the project folder path changed through a symlink."
                .to_string(),
        );
    }
    Ok((resolved, fd))
}

fn dir_fd_contains_regular_manifest(dir_fd: RawFd, name: &std::ffi::CStr) -> bool {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is an open directory fd, `name` is a static C string, and
    // `fstatat(..., AT_SYMLINK_NOFOLLOW)` inspects metadata without opening FIFOs.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return false;
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

fn verify_project_root_in_dir_fd(dir_fd: RawFd) -> Result<(), String> {
    if dir_fd_contains_regular_manifest(dir_fd, c"package.json")
        || dir_fd_contains_regular_manifest(dir_fd, c"lpm.json")
    {
        return Ok(());
    }
    Err("The project folder no longer contains package.json or lpm.json.".to_string())
}

/// Validates that `project_dir` is an existing non-symlink directory owned by
/// the current user and not world-writable before spawning a dev server inside it.
pub fn validate_relaunch_project_dir(project_dir: &Path) -> Result<PathBuf, String> {
    let (resolved, _fd) = open_validated_project_dir(project_dir)?;
    Ok(resolved)
}

fn unix_exit_code(status: ExitStatus) -> Option<i32> {
    status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
}

fn is_normal_exit_code(code: Option<i32>) -> bool {
    matches!(code, Some(0 | 129 | 130 | 143))
}

/// Spawns `lpm dev` or `lpm run <script>` detached in its own session (`setsid`)
/// with its working directory bound to the validated directory descriptor via
/// `fchdir` so the restarted server survives menubar restarts and upgrades.
///
/// `on_exit` is ONLY called when the child remains running past the initial
/// probe window (i.e. when `Ok(RelaunchSpawnOutcome::Running { .. })` is
/// returned). Immediate exits are reported directly through the return value.
pub fn spawn_session_detached(
    root: &LpmRoot,
    project_dir: &Path,
    spec: &RelaunchSpec,
    on_exit: impl FnOnce(Option<i32>, Option<PathBuf>) + Send + 'static,
) -> Result<RelaunchSpawnOutcome, String> {
    let (resolved_dir, dir_fd) = open_validated_project_dir(project_dir)?;
    verify_project_root_in_dir_fd(dir_fd.as_raw_fd())?;
    let args = build_relaunch_args(spec)?;
    let exe = crate::resolve_live_executable(Some(root))
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;
    let effective_path = resolve_relaunch_path_for_spec(spec);
    let (stdout_cfg, stderr_cfg, log_path) = open_relaunch_log_stdio(root);
    let log_file_name = log_path
        .as_deref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|name| is_safe_session_log_filename(name))
        .map(str::to_owned);
    let raw_dir_fd = dir_fd.as_raw_fd();

    let mut command = Command::new(&exe);
    command
        .args(&args)
        .env("LPM_HOME", root.root())
        .env("PATH", &effective_path)
        .env("PWD", &resolved_dir)
        .env_remove("LPM_SESSIONS_READY_FD")
        .env_remove("LPM_SESSIONS_QUIET_START")
        .stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg);
    if let Some(ref name) = log_file_name {
        command.env(SESSION_LOG_FILE_ENV, name);
    } else {
        command.env_remove(SESSION_LOG_FILE_ENV);
    }

    // SAFETY: `setsid()` and `fchdir()` are async-signal-safe. `dir_fd` stays
    // open in the parent until after `command.spawn()` returns, and `O_CLOEXEC`
    // closes it automatically upon `exec` in the child.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fchdir(raw_dir_fd) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let spawn_result = command.spawn();
    drop(dir_fd);
    let mut child = spawn_result.map_err(|error| format!("Could not start session: {error}"))?;

    // Briefly observe for immediate startup failures (e.g. invalid config or
    // missing script) so the user gets immediate feedback in the popover.
    std::thread::sleep(EARLY_EXIT_CHECK_DELAY);
    if let Ok(Some(status)) = child.try_wait() {
        let code = unix_exit_code(status);
        if is_normal_exit_code(code) {
            return Ok(RelaunchSpawnOutcome::ExitedCleanly { log_path });
        }
        let suffix = log_path
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|name| format!(" (see sessions/logs/{name})"))
            .unwrap_or_default();
        let message = match code {
            Some(code) => format!("Session exited immediately with code {code}{suffix}."),
            None => format!("Session exited immediately{suffix}."),
        };
        return Ok(RelaunchSpawnOutcome::FailedImmediate {
            exit_code: code,
            log_path,
            message,
        });
    }

    let child_pid = child.id();
    let log_for_reaper = log_path.clone();
    let _ = std::thread::Builder::new()
        .name("lpm-sessions-relaunch-reap".to_string())
        .spawn(move || {
            let code = child.wait().ok().and_then(unix_exit_code);
            on_exit(code, log_for_reaper);
        });
    Ok(RelaunchSpawnOutcome::Running {
        child_pid,
        log_path,
    })
}

fn open_relaunch_log_stdio(root: &LpmRoot) -> (Stdio, Stdio, Option<PathBuf>) {
    let logs_dir = root.sessions_dir().join("logs");
    if ensure_private_directory(&logs_dir).is_err() {
        return (Stdio::null(), Stdio::null(), None);
    }
    prune_old_logs(root, &logs_dir);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let log_path = logs_dir.join(format!("relaunch-{ts}-{:08x}.log", rand::random::<u32>()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    match options.open(&log_path) {
        Ok(file) => match file.try_clone() {
            Ok(err_file) => (Stdio::from(file), Stdio::from(err_file), Some(log_path)),
            Err(_) => (Stdio::from(file), Stdio::null(), Some(log_path)),
        },
        Err(_) => (Stdio::null(), Stdio::null(), None),
    }
}

fn prune_old_logs(root: &LpmRoot, logs_dir: &Path) {
    const MIN_UNPROTECTED_LOGS: usize = 4;

    let Ok(entries) = std::fs::read_dir(logs_dir) else {
        return;
    };
    let Some(protected) = lpm_runner::dev_session::active_session_log_files(root) else {
        return;
    };
    let mut protected_present = 0usize;
    let mut files: Vec<(SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name_str = name.to_str()?;
            if !name_str.starts_with("relaunch-") || !name_str.ends_with(".log") {
                return None;
            }
            let meta = entry.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            if protected.contains(name_str) {
                protected_present += 1;
                return None;
            }
            let modified = meta.modified().unwrap_or(UNIX_EPOCH);
            Some((modified, entry.path()))
        })
        .collect();
    // Always keep at least a small floor of recent unprotected logs so a newly
    // spawned relaunch that hasn't published its session record yet is never pruned.
    let unprotected_limit = MAX_RELAUNCH_LOG_FILES
        .saturating_sub(protected_present)
        .max(MIN_UNPROTECTED_LOGS);
    if files.len() < unprotected_limit {
        return;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in files.into_iter().skip(unprotected_limit.saturating_sub(1)) {
        let _ = std::fs::remove_file(path);
    }
}

fn open_session_log_strict(
    root: &LpmRoot,
    log_file: &str,
) -> Result<(std::fs::File, PathBuf), String> {
    if !is_safe_session_log_filename(log_file) {
        return Err("Invalid session log path.".to_string());
    }

    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };

    let verify_owned_dir = |fd: RawFd| -> Result<(), String> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is an open file descriptor and `st` is writable.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err("Could not verify session logs directory.".to_string());
        }
        // SAFETY: `fstat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err("Invalid session log path.".to_string());
        }
        if st.st_uid != euid {
            return Err("Refusing to read a session log owned by another user.".to_string());
        }
        Ok(())
    };

    let open_dir_at = |dirfd: RawFd, name: &str| -> Result<OwnedFd, std::io::Error> {
        let c_name = CString::new(name).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path component")
        })?;
        let flags = libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC;
        // SAFETY: `c_name` is a valid NUL-terminated string and `dirfd` is an open directory fd.
        let fd = unsafe { libc::openat(dirfd, c_name.as_ptr(), flags) };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            // SAFETY: `fd` is a newly opened descriptor exclusively owned here.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    };

    let map_step_err = |error: std::io::Error| -> String {
        if error.kind() == std::io::ErrorKind::NotFound {
            "The log file for this session is no longer on disk.".to_string()
        } else if error.raw_os_error() == Some(libc::ELOOP)
            || error.raw_os_error() == Some(libc::ENOTDIR)
        {
            "Invalid session log path.".to_string()
        } else {
            format!("Could not read session log: {error}")
        }
    };

    let root_c = CString::new(root.root().as_os_str().as_bytes())
        .map_err(|_| "Invalid LPM home path.".to_string())?;
    // SAFETY: `root_c` is a valid NUL-terminated path string.
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err("The log file for this session is no longer on disk.".to_string());
    }
    // SAFETY: `root_raw` is a newly opened descriptor exclusively owned here.
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    let sessions_fd = open_dir_at(root_fd.as_raw_fd(), "sessions").map_err(map_step_err)?;
    verify_owned_dir(sessions_fd.as_raw_fd())?;
    let logs_fd = open_dir_at(sessions_fd.as_raw_fd(), "logs").map_err(map_step_err)?;
    verify_owned_dir(logs_fd.as_raw_fd())?;

    let c_leaf = CString::new(log_file).map_err(|_| "Invalid session log path.".to_string())?;
    // SAFETY: `logs_fd` was verified step-by-step without symlinks.
    let file_raw = unsafe {
        libc::openat(
            logs_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_raw < 0 {
        return Err(map_step_err(std::io::Error::last_os_error()));
    }
    // SAFETY: `file_raw` is a newly opened descriptor exclusively owned by `File`.
    let file = unsafe { std::fs::File::from_raw_fd(file_raw) };

    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `file` is open and `st` is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err("Could not verify session log file.".to_string());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err("Session log path is not a regular file.".to_string());
    }
    if st.st_uid != euid {
        return Err("Refusing to read a session log owned by another user.".to_string());
    }

    let verified_path = root.sessions_dir().join("logs").join(log_file);
    Ok((file, verified_path))
}

/// Safely reads up to the final 64 KiB of a detached session relaunch log
/// using descriptor-relative `openat` with `O_NOFOLLOW` across
/// `sessions` -> `logs` -> `<log_file>`, stripping ANSI and bidi controls.
pub fn read_session_log_content(
    root: &LpmRoot,
    log_file: &str,
) -> Result<(String, PathBuf), String> {
    let (mut file, verified_path) = open_session_log_strict(root, log_file)?;
    let meta = file
        .metadata()
        .map_err(|error| format!("Could not read session log: {error}"))?;
    if !meta.is_file() {
        return Err("Session log path is not a regular file.".to_string());
    }

    let total_len = meta.len();
    let mut truncated_head = total_len > MAX_SESSION_LOG_READ_BYTES;
    if truncated_head {
        let _ = file.seek(SeekFrom::Start(total_len - MAX_SESSION_LOG_READ_BYTES));
    }
    let mut bytes = Vec::with_capacity(total_len.min(MAX_SESSION_LOG_READ_BYTES) as usize);
    (&mut file)
        .take(MAX_SESSION_LOG_READ_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read session log: {error}"))?;
    if bytes.is_empty() && truncated_head {
        truncated_head = false;
        let _ = file.seek(SeekFrom::Start(0));
        (&mut file)
            .take(MAX_SESSION_LOG_READ_BYTES)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Could not read session log: {error}"))?;
    }

    let slice = if truncated_head {
        crate::crons::trim_partial_utf8_and_first_line(&bytes)
    } else {
        &bytes[..]
    };
    let raw = String::from_utf8_lossy(slice);
    let mut cleaned = crate::crons::sanitize_multiline_log(&raw, 12_000);
    if cleaned.trim().is_empty() {
        return Ok(("(No output captured yet.)".to_string(), verified_path));
    }
    if truncated_head && !cleaned.starts_with("…\n") {
        cleaned = format!("…\n{cleaned}");
    }
    Ok((cleaned, verified_path))
}

/// Verifies that `sessions/logs/<log_file>` is a non-symlink regular file
/// owned by the current user before revealing it in Finder.
pub fn verify_session_log_for_reveal(root: &LpmRoot, log_file: &str) -> Result<PathBuf, String> {
    let (_file, path) = open_session_log_strict(root, log_file)?;
    Ok(path)
}

fn sanitized_captured_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return None;
    }
    let mut kept = Vec::new();
    for entry in raw.split(':').filter(|s| !s.is_empty()) {
        // Reject relative entries (such as `.` or `bin`) that could hijack lookup.
        if !entry.starts_with('/') {
            continue;
        }
        if !kept.iter().any(|existing: &String| existing == entry) {
            kept.push(entry.to_string());
        }
    }
    if kept.is_empty() {
        return None;
    }
    let joined = kept.join(":");
    if is_minimal_system_path(&joined) {
        None
    } else {
        Some(joined)
    }
}

fn resolve_relaunch_path_for_spec(spec: &RelaunchSpec) -> String {
    if let Some(captured) = spec.launch_path().and_then(sanitized_captured_path) {
        let home = crate::update::operating_system_home_dir()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
        return merge_fallback_paths(&captured, home.as_deref());
    }
    resolve_relaunch_path()
}

/// Resolves a usable `PATH` for dev servers spawned from the menubar.
///
/// When the menubar was started by launchd at login, `PATH` is restricted to
/// `/usr/bin:/bin:/usr/sbin:/sbin` (missing Homebrew, nvm, bun, etc.). In that
/// case this probes the user's login shell (bounded to 2s) and merges standard
/// macOS tool directories as fallback. Successful probes expire after 5 minutes
/// so newly installed toolchains are picked up; transient failures retry after
/// a cooldown without overwriting an existing resolved cache entry.
pub fn resolve_relaunch_path() -> String {
    if let Ok(current) = std::env::var("PATH")
        && !is_minimal_system_path(&current)
    {
        return current;
    }
    {
        let cache = CACHED_LOGIN_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        match cache.as_ref() {
            Some(CachedPathProbe::Resolved {
                value,
                probed_at,
                retry_after,
            }) if probed_at.elapsed() < LOGIN_PATH_RESOLVED_TTL
                || retry_after.is_some_and(|deadline| now < deadline) =>
            {
                return value.clone();
            }
            Some(CachedPathProbe::Fallback { value, failed_at })
                if failed_at.elapsed() < LOGIN_PATH_RETRY_COOLDOWN =>
            {
                return value.clone();
            }
            _ => {}
        }
    }

    let home = crate::update::operating_system_home_dir()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let probed = probe_login_shell_path(home.as_deref());
    // Pass "" when probing fails so user/Homebrew directories precede `/usr/bin`.
    let merged = merge_fallback_paths(probed.as_deref().unwrap_or(""), home.as_deref());
    let mut cache = CACHED_LOGIN_PATH
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if probed.is_some() {
        *cache = Some(CachedPathProbe::Resolved {
            value: merged.clone(),
            probed_at: Instant::now(),
            retry_after: None,
        });
        return merged;
    }
    if let Some(CachedPathProbe::Resolved {
        value, retry_after, ..
    }) = cache.as_mut()
    {
        *retry_after = Some(Instant::now() + LOGIN_PATH_RETRY_COOLDOWN);
        return value.clone();
    }
    *cache = Some(CachedPathProbe::Fallback {
        value: merged.clone(),
        failed_at: Instant::now(),
    });
    merged
}

fn is_minimal_system_path(path: &str) -> bool {
    path.split(':')
        .filter(|s| !s.is_empty())
        .all(|entry| matches!(entry, "/usr/bin" | "/bin" | "/usr/sbin" | "/sbin"))
}

fn probe_login_shell_path(home: Option<&Path>) -> Option<String> {
    let shell = user_login_shell()?;
    let shell_name = shell.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let snippet = if shell_name == "fish" {
        format!("printf '\\n{PATH_START_MARKER}%s{PATH_END_MARKER}\\n' (string join : $PATH)")
    } else {
        format!("printf '\\n{PATH_START_MARKER}%s{PATH_END_MARKER}\\n' \"$PATH\"")
    };

    let mut cmd = Command::new(&shell);
    cmd.env_clear()
        .arg("-lc")
        .arg(&snippet)
        .env("PATH", DEFAULT_SYSTEM_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    if let Some(home_dir) = home {
        cmd.env("HOME", home_dir);
    }
    if let Ok(user) = std::env::var("USER") {
        cmd.env("USER", user);
    }

    let mut child = cmd.spawn().ok()?;
    let pgid = i32::try_from(child.id()).ok();
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while buf.len() < LOGIN_PATH_MAX_OUTPUT {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = LOGIN_PATH_MAX_OUTPUT - buf.len();
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                    if buf
                        .windows(PATH_END_MARKER.len())
                        .any(|w| w == PATH_END_MARKER.as_bytes())
                    {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(buf);
    });

    let kill_group = |child: &mut std::process::Child| {
        if let Some(pgid) = pgid {
            // SAFETY: `pgid` is the child's own process group created via `process_group(0)`.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };

    let deadline = Instant::now() + LOGIN_PATH_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                kill_group(&mut child);
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                kill_group(&mut child);
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let bytes = rx.recv_timeout(Duration::from_millis(200)).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    extract_sentinel_path(&text)
}

fn passwd_login_shell() -> Option<PathBuf> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer_len = 16 * 1024usize;
    loop {
        let mut buffer = vec![0u8; buffer_len];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `entry` and `buffer` are valid writable buffers for their sizes.
        let status = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer_len < 1024 * 1024 {
            buffer_len *= 2;
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: successful `getpwuid_r` initialized `*result`.
        let shell = unsafe { (*result).pw_shell };
        if shell.is_null() {
            return None;
        }
        // SAFETY: `pw_shell` is a valid NUL-terminated C string.
        let bytes = unsafe { std::ffi::CStr::from_ptr(shell) }.to_bytes();
        return Some(PathBuf::from(OsString::from_vec(bytes.to_vec())));
    }
}

fn is_allowed_login_shell(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let name_ok = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| matches!(name, "zsh" | "bash" | "sh" | "fish"));
    name_ok && crate::is_safe_executable_file(path)
}

fn user_login_shell() -> Option<PathBuf> {
    if let Some(shell) = passwd_login_shell()
        && is_allowed_login_shell(&shell)
    {
        return Some(shell);
    }
    for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
        let path = PathBuf::from(candidate);
        if is_allowed_login_shell(&path) {
            return Some(path);
        }
    }
    None
}

fn extract_sentinel_path(output: &str) -> Option<String> {
    let start = output.find(PATH_START_MARKER)? + PATH_START_MARKER.len();
    let tail = &output[start..];
    let end = tail.find(PATH_END_MARKER)?;
    let value = tail[..end].trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_string())
}

fn preferred_nvm_node_bin(home: &Path) -> Option<PathBuf> {
    let nvm_dir = home.join(".nvm");
    let versions_dir = nvm_dir.join("versions").join("node");
    let entries = std::fs::read_dir(&versions_dir).ok()?;

    let default_prefix = std::fs::read_to_string(nvm_dir.join("alias").join("default"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut parsed: Vec<((u64, u64, u64), String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let trimmed = name_str.strip_prefix('v').unwrap_or(name_str);
        let mut parts = trimmed.split('.');
        let (Some(maj), Some(min), Some(pat)) = (
            parts.next().and_then(|s| s.parse::<u64>().ok()),
            parts.next().and_then(|s| s.parse::<u64>().ok()),
            parts.next().and_then(|s| s.parse::<u64>().ok()),
        ) else {
            continue;
        };
        let bin = entry.path().join("bin");
        if !bin.is_dir() {
            continue;
        }
        parsed.push(((maj, min, pat), name_str.to_string(), bin));
    }
    parsed.sort_by_key(|a| std::cmp::Reverse(a.0));

    if let Some(prefix) = default_prefix.as_deref() {
        let clean = prefix.strip_prefix('v').unwrap_or(prefix);
        if let Some((_, _, bin)) = parsed.iter().find(|(_, name, _)| {
            let trimmed = name.strip_prefix('v').unwrap_or(name);
            trimmed == clean
                || trimmed
                    .strip_prefix(clean)
                    .is_some_and(|rest| rest.starts_with('.'))
        }) {
            return Some(bin.clone());
        }
    }
    parsed.into_iter().next().map(|(_, _, bin)| bin)
}

fn merge_fallback_paths(base: &str, home: Option<&Path>) -> String {
    let mut parts: Vec<String> = base
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let mut append_if_missing = |entry: String| {
        if !entry.is_empty() && !parts.iter().any(|existing| existing == &entry) {
            parts.push(entry);
        }
    };
    if let Some(home_dir) = home {
        for rel in [
            ".lpm/bin",
            ".n/bin",
            ".volta/bin",
            ".local/share/mise/shims",
            ".asdf/shims",
            ".bun/bin",
            ".cargo/bin",
            ".local/bin",
        ] {
            let candidate = home_dir.join(rel);
            if candidate.is_dir()
                && let Some(s) = candidate.to_str()
            {
                append_if_missing(s.to_string());
            }
        }
        if let Some(nvm_bin) = preferred_nvm_node_bin(home_dir)
            && let Some(s) = nvm_bin.to_str()
        {
            append_if_missing(s.to_string());
        }
    }
    for sys in [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ] {
        if matches!(sys, "/usr/bin" | "/bin" | "/usr/sbin" | "/sbin") || Path::new(sys).is_dir() {
            append_if_missing(sys.to_string());
        }
    }
    parts.join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_runner::dev_session::DevRelaunchFlags;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn build_relaunch_args_defaults_to_no_tunnel_and_preserves_explicit_flags_and_services() {
        assert_eq!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: None,
                services: Vec::new(),
                flags: DevRelaunchFlags::default(),
            })
            .unwrap(),
            vec!["dev", "--no-open", "--no-tunnel"]
        );

        // Config-derived tunnel (tunnel=true, tunnel_explicit=false) omits `--tunnel` so
        // removing `tunnel.domain` from `lpm.json` stops opening a tunnel on restart.
        assert_eq!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: None,
                services: Vec::new(),
                flags: DevRelaunchFlags {
                    tunnel: true,
                    tunnel_explicit: false,
                    tunnel_auth: true,
                    no_inspect: true,
                    ..Default::default()
                },
            })
            .unwrap(),
            vec!["dev", "--no-open", "--tunnel-auth", "--no-inspect"]
        );

        assert_eq!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: Some("staging".to_string()),
                services: vec!["web".to_string(), "api".to_string()],
                flags: DevRelaunchFlags {
                    tunnel: true,
                    tunnel_explicit: true,
                    tunnel_auth: true,
                    https: true,
                    https_explicit: true,
                    no_https: false,
                    network: true,
                    scrub_env: true,
                    no_install: true,
                    no_verify_deps: true,
                    no_env_check: true,
                    no_inspect: false,
                    inspect_port: Some(49152),
                    port: Some(4321),
                    host: Some("dev.local".to_string()),
                    tunnel_domain: Some("acme.lpm.llc".to_string()),
                    requested_environment: None,
                    has_extra_args: false,
                    launch_path: None,
                    selected_services: Vec::new(),
                },
            })
            .unwrap(),
            vec![
                "dev",
                "--no-open",
                "--tunnel",
                "--tunnel-auth",
                "--domain",
                "acme.lpm.llc",
                "--inspect-port",
                "49152",
                "--https",
                "--network",
                "--scrub-env",
                "--no-install",
                "--no-verify-deps",
                "--no-env-check",
                "--port",
                "4321",
                "--host",
                "dev.local",
                "--env",
                "staging",
                "web",
                "api",
            ]
        );

        assert_eq!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "dev".to_string(),
                environment: Some("development".to_string()),
                scrub_env: true,
                no_env_check: true,
                no_verify_deps: true,
                has_extra_args: false,
                launch_path: None,
            })
            .unwrap(),
            vec![
                "run",
                "--env",
                "development",
                "--scrub-env",
                "--no-env-check",
                "--no-verify-deps",
                "dev"
            ]
        );
    }

    #[test]
    fn build_relaunch_args_rejects_custom_extra_args_flag_injection_and_control_characters() {
        assert!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "dev".to_string(),
                environment: None,
                scrub_env: false,
                no_env_check: false,
                no_verify_deps: false,
                has_extra_args: true,
                launch_path: None,
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: None,
                services: Vec::new(),
                flags: DevRelaunchFlags {
                    has_extra_args: true,
                    ..Default::default()
                },
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "--all".to_string(),
                environment: None,
                scrub_env: false,
                no_env_check: false,
                no_verify_deps: false,
                has_extra_args: false,
                launch_path: None,
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: Some("--evil".to_string()),
                services: Vec::new(),
                flags: DevRelaunchFlags::default(),
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: None,
                services: vec!["--tunnel".to_string()],
                flags: DevRelaunchFlags::default(),
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: None,
                services: Vec::new(),
                flags: DevRelaunchFlags {
                    port: Some(0),
                    ..Default::default()
                },
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "dev\nrm -rf /".to_string(),
                environment: None,
                scrub_env: false,
                no_env_check: false,
                no_verify_deps: false,
                has_extra_args: false,
                launch_path: None,
            })
            .is_err()
        );
    }

    #[test]
    fn validate_relaunch_project_dir_rejects_symlinks_world_writable_and_missing_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let valid = dir.path().join("project");
        std::fs::create_dir(&valid).unwrap();
        std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_relaunch_project_dir(&valid).is_ok());
        let (_, fd) = open_validated_project_dir(&valid).unwrap();
        assert!(
            verify_project_root_in_dir_fd(fd.as_raw_fd()).is_err(),
            "directory without package.json or lpm.json must be rejected"
        );
        // A FIFO named package.json must be rejected immediately without blocking.
        let fifo = CString::new(valid.join("package.json").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is NUL-terminated and inside our temp dir.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(verify_project_root_in_dir_fd(fd.as_raw_fd()).is_err());
        std::fs::remove_file(valid.join("package.json")).unwrap();

        std::fs::write(valid.join("package.json"), "{}").unwrap();
        assert!(verify_project_root_in_dir_fd(fd.as_raw_fd()).is_ok());

        // Symlinked target directory must be rejected.
        let link = dir.path().join("project-link");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(validate_relaunch_project_dir(&link).is_err());

        // Symlinked parent directory must also be rejected when path diverges.
        let parent_link = dir.path().join("parent-link");
        let sub = dir.path().join("real-parent").join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        std::os::unix::fs::symlink(dir.path().join("real-parent"), &parent_link).unwrap();
        assert!(validate_relaunch_project_dir(&parent_link.join("nested")).is_err());

        // World-writable directory (even with sticky bit) must be rejected.
        let world_writable = dir.path().join("shared-tmp");
        std::fs::create_dir(&world_writable).unwrap();
        std::fs::set_permissions(&world_writable, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(validate_relaunch_project_dir(&world_writable).is_err());

        // Regular file must be rejected.
        let file = dir.path().join("file.txt");
        std::fs::write(&file, "hi").unwrap();
        assert!(validate_relaunch_project_dir(&file).is_err());

        // Relative path must be rejected.
        assert!(validate_relaunch_project_dir(Path::new("relative/dir")).is_err());
    }

    #[test]
    fn open_relaunch_log_stdio_creates_owner_only_files_and_prunes_oldest() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let project = dir.path().join("live-app");
        std::fs::create_dir_all(&project).unwrap();

        let (_out, _err, protected_path) = open_relaunch_log_stdio(&root);
        let protected_path = protected_path.expect("protected log file");
        let protected_name = protected_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap()
            .to_string();

        let identity = lpm_runner::dev_session::DevLaunchIdentity::new();
        let mut launch = identity.next(lpm_runner::dev_session::DevLaunchDetails::new(
            lpm_runner::dev_session::ReadinessEvidence::Listener,
        ));
        launch.log_file = Some(protected_name);
        let mut lease = lpm_runner::dev_session::PreparedDevSession::prepare_in(
            &root,
            lpm_runner::dev_session::DevSessionEndpoint {
                project_dir: &project,
                target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 4321),
                owner_pid: None,
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(launch),
        )
        .unwrap()
        .commit()
        .unwrap();

        for _ in 0..23 {
            let (_out, _err, path) = open_relaunch_log_stdio(&root);
            let path = path.expect("log file should be created");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(
            protected_path.exists(),
            "log referenced by a live session must never be pruned"
        );
        let count = std::fs::read_dir(root.sessions_dir().join("logs"))
            .unwrap()
            .count();
        assert!(count <= MAX_RELAUNCH_LOG_FILES);
        lease.suppress_recent_history();

        // When a corrupt published session record makes the protection scan incomplete,
        // `prune_old_logs` must skip deletion so no live log can be removed.
        let corrupt = root.dev_sessions_dir().join("corrupt.json");
        std::fs::write(&corrupt, b"not-json").unwrap();
        let before = std::fs::read_dir(root.sessions_dir().join("logs"))
            .unwrap()
            .count();
        for _ in 0..3 {
            let (_out, _err, path) = open_relaunch_log_stdio(&root);
            assert!(path.is_some());
        }
        let after = std::fs::read_dir(root.sessions_dir().join("logs"))
            .unwrap()
            .count();
        assert_eq!(after, before + 3);
        let _ = std::fs::remove_file(&corrupt);
    }

    #[test]
    fn extract_sentinel_path_ignores_shell_banner_noise_and_rejects_control_chars() {
        let noisy = "Welcome to zsh!\n__LPM_PATH_START__/opt/homebrew/bin:/usr/bin:/bin__LPM_PATH_END__\nbye\n";
        assert_eq!(
            extract_sentinel_path(noisy).as_deref(),
            Some("/opt/homebrew/bin:/usr/bin:/bin")
        );
        assert_eq!(
            extract_sentinel_path("__LPM_PATH_START__/usr/bin\x00/evil__LPM_PATH_END__"),
            None
        );
        assert_eq!(extract_sentinel_path("no markers here"), None);
    }

    #[test]
    fn is_minimal_system_path_detects_launchd_bare_path() {
        assert!(is_minimal_system_path("/usr/bin:/bin:/usr/sbin:/sbin"));
        assert!(is_minimal_system_path(""));
        assert!(!is_minimal_system_path("/opt/homebrew/bin:/usr/bin:/bin"));
    }

    #[test]
    fn merge_fallback_paths_puts_user_and_nvm_default_before_system_dirs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".nvm/versions/node/v18.19.0/bin")).unwrap();
        std::fs::create_dir_all(dir.path().join(".nvm/versions/node/v22.12.0/bin")).unwrap();
        std::fs::create_dir_all(dir.path().join(".nvm/alias")).unwrap();
        std::fs::write(dir.path().join(".nvm/alias/default"), "18\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".n/bin")).unwrap();
        std::fs::create_dir_all(dir.path().join(".volta/bin")).unwrap();

        let merged = merge_fallback_paths("", Some(dir.path()));
        let parts: Vec<&str> = merged.split(':').collect();
        let n_pos = parts.iter().position(|p| p.ends_with(".n/bin")).unwrap();
        let nvm_pos = parts
            .iter()
            .position(|p| p.ends_with(".nvm/versions/node/v18.19.0/bin"))
            .unwrap();
        let usr_bin_pos = parts.iter().position(|p| *p == "/usr/bin").unwrap();
        assert!(n_pos < usr_bin_pos);
        assert!(nvm_pos < usr_bin_pos);

        let custom = merge_fallback_paths("/custom/bin:/usr/bin", Some(dir.path()));
        let custom_parts: Vec<&str> = custom.split(':').collect();
        assert_eq!(custom_parts[0], "/custom/bin");
        assert_eq!(custom_parts[1], "/usr/bin");
        assert_eq!(custom_parts.iter().filter(|p| **p == "/usr/bin").count(), 1);
    }

    #[test]
    fn sanitized_captured_path_drops_relative_entries_minimal_paths_and_duplicates() {
        assert_eq!(
            sanitized_captured_path(".:/Users/me/.n/bin:relative:/Users/me/.n/bin:/usr/bin")
                .as_deref(),
            Some("/Users/me/.n/bin:/usr/bin")
        );
        assert_eq!(sanitized_captured_path(".:/usr/bin:/bin"), None);
        assert_eq!(sanitized_captured_path(".\n/usr/bin"), None);
    }

    #[test]
    fn is_allowed_login_shell_accepts_system_shells_and_rejects_untrusted_binaries() {
        assert!(is_allowed_login_shell(Path::new("/bin/sh")));
        assert!(!is_allowed_login_shell(Path::new("sh")));
        assert!(!is_allowed_login_shell(Path::new("/usr/bin/env")));
    }

    #[test]
    fn read_session_log_content_reads_regular_log_sanitizes_ansi_and_tails_large_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let logs_dir = root.sessions_dir().join("logs");
        std::fs::create_dir_all(&logs_dir).unwrap();

        let empty_name = "relaunch-1798488384-00000001.log";
        std::fs::write(logs_dir.join(empty_name), "").unwrap();
        let (empty_text, verified) = read_session_log_content(&root, empty_name).unwrap();
        assert_eq!(empty_text, "(No output captured yet.)");
        assert_eq!(verified, logs_dir.join(empty_name));
        assert_eq!(
            verify_session_log_for_reveal(&root, empty_name).unwrap(),
            verified
        );

        let ansi_name = "relaunch-1798488384-00000002.log";
        std::fs::write(
            logs_dir.join(ansi_name),
            "\x1b[32mready\x1b[0m on \u{202e}localhost:3000\r\nline 2\n",
        )
        .unwrap();
        let (cleaned, _) = read_session_log_content(&root, ansi_name).unwrap();
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\u{202e}'));
        assert!(!cleaned.contains('\r'));
        assert!(cleaned.contains("ready on "));
        assert!(cleaned.contains("localhost:3000\nline 2\n"));

        let large_name = "relaunch-1798488384-00000003.log";
        let mut large = String::new();
        for i in 0..4_000 {
            large.push_str(&format!("line {i:04} — café server log\n"));
        }
        assert!(large.len() as u64 > MAX_SESSION_LOG_READ_BYTES);
        std::fs::write(logs_dir.join(large_name), &large).unwrap();
        let (tailed, _) = read_session_log_content(&root, large_name).unwrap();
        assert!(tailed.starts_with("…\n"));
        assert!(tailed.contains("line 3999 — café server log"));
    }

    #[test]
    fn read_session_log_content_rejects_traversal_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let logs_dir = root.sessions_dir().join("logs");
        std::fs::create_dir_all(&logs_dir).unwrap();

        let outside = dir.path().join("outside-secret.log");
        std::fs::write(&outside, "secret").unwrap();

        for bad in [
            "../outside-secret.log",
            "other.log",
            "relaunch-../outside.log",
            "relaunch-foo/bar.log",
        ] {
            assert!(read_session_log_content(&root, bad).is_err(), "{bad}");
            assert!(verify_session_log_for_reveal(&root, bad).is_err(), "{bad}");
        }

        // Leaf symlink must be rejected.
        let leaf_link_name = "relaunch-1798488384-deadbeef.log";
        std::os::unix::fs::symlink(&outside, logs_dir.join(leaf_link_name)).unwrap();
        assert!(read_session_log_content(&root, leaf_link_name).is_err());
        assert!(verify_session_log_for_reveal(&root, leaf_link_name).is_err());
        std::fs::remove_file(logs_dir.join(leaf_link_name)).unwrap();

        // FIFO must be rejected without blocking.
        let fifo_name = "relaunch-1798488384-f1f00001.log";
        let fifo_c = CString::new(logs_dir.join(fifo_name).as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_c` is NUL-terminated inside our temp dir.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert!(read_session_log_content(&root, fifo_name).is_err());
        assert!(verify_session_log_for_reveal(&root, fifo_name).is_err());
        std::fs::remove_file(logs_dir.join(fifo_name)).unwrap();

        // Symlinked `logs` directory must be rejected.
        let alt_logs = dir.path().join("alt-logs");
        std::fs::create_dir_all(&alt_logs).unwrap();
        let valid_name = "relaunch-1798488384-cafebabe.log";
        std::fs::write(alt_logs.join(valid_name), "hi").unwrap();
        std::fs::remove_dir_all(&logs_dir).unwrap();
        std::os::unix::fs::symlink(&alt_logs, &logs_dir).unwrap();
        assert!(read_session_log_content(&root, valid_name).is_err());
        assert!(verify_session_log_for_reveal(&root, valid_name).is_err());
    }
}
