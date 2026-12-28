//! Validated detached relaunch for recently stopped `lpm dev` / `lpm run`
//! sessions triggered from the macOS menu bar popover.

use crate::private_dir::ensure_private_directory;
use lpm_common::LpmRoot;
use lpm_runner::dev_session::RelaunchSpec;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_RELAUNCH_LOG_FILES: usize = 20;
const LOGIN_PATH_TIMEOUT: Duration = Duration::from_secs(2);
const LOGIN_PATH_MAX_OUTPUT: u64 = 64 * 1024;
const EARLY_EXIT_CHECK_DELAY: Duration = Duration::from_millis(150);
const PATH_START_MARKER: &str = "__LPM_PATH_START__";
const PATH_END_MARKER: &str = "__LPM_PATH_END__";
const DEFAULT_SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

static CACHED_LOGIN_PATH: OnceLock<String> = OnceLock::new();

/// Validates that a typed [`RelaunchSpec`] contains safe, non-flag identifiers.
pub fn validate_relaunch_spec(spec: &RelaunchSpec) -> Result<(), String> {
    if let Some(env) = spec.environment() {
        validate_identifier(env, "environment name", true)?;
    }
    if let RelaunchSpec::RunScript { script, .. } = spec {
        validate_identifier(script, "script name", false)?;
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
pub fn build_relaunch_args(spec: &RelaunchSpec) -> Result<Vec<String>, String> {
    validate_relaunch_spec(spec)?;
    match spec {
        RelaunchSpec::Dev { environment, .. } => {
            let mut args = vec!["dev".to_string(), "--no-open".to_string()];
            if let Some(env) = environment {
                args.push("--env".to_string());
                args.push(env.clone());
            }
            Ok(args)
        }
        RelaunchSpec::RunScript {
            script,
            environment,
        } => {
            let mut args = vec!["run".to_string()];
            if let Some(env) = environment {
                args.push("--env".to_string());
                args.push(env.clone());
            }
            args.push(script.clone());
            Ok(args)
        }
    }
}

/// Validates that `project_dir` is an existing directory owned by the current
/// user (and not world-writable) before spawning a dev server inside it.
pub fn validate_relaunch_project_dir(project_dir: &Path) -> Result<PathBuf, String> {
    let canonical = std::fs::canonicalize(project_dir)
        .map_err(|_| "The project folder no longer exists.".to_string())?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|_| "The project folder is no longer accessible.".to_string())?;
    if !meta.is_dir() {
        return Err("The project path is not a directory.".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: `geteuid` has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(
                "Refusing to start a session in a folder owned by another user.".to_string(),
            );
        }
        if meta.mode() & 0o002 != 0 && meta.mode() & 0o1000 == 0 {
            return Err("Refusing to start a session in a world-writable folder.".to_string());
        }
    }
    Ok(canonical)
}

/// Spawns `lpm dev` or `lpm run <script>` detached in its own session (`setsid`)
/// so the restarted server survives menubar restarts and upgrades.
pub fn spawn_session_detached(
    root: &LpmRoot,
    project_dir: &Path,
    spec: &RelaunchSpec,
    on_exit: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let canonical_dir = validate_relaunch_project_dir(project_dir)?;
    let args = build_relaunch_args(spec)?;
    let exe = crate::resolve_live_executable(Some(root))
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;
    let effective_path = resolve_relaunch_path();
    let (stdout_cfg, stderr_cfg) = open_relaunch_log_stdio(root);

    let mut command = Command::new(&exe);
    command
        .args(&args)
        .current_dir(&canonical_dir)
        .env("LPM_HOME", root.root())
        .env("PATH", &effective_path)
        .env_remove("LPM_SESSIONS_READY_FD")
        .env_remove("LPM_SESSIONS_QUIET_START")
        .stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // SAFETY: `setsid()` is async-signal-safe and detaches the dev server
        // from the menubar session so upgrades/restarts do not terminate it.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("Could not start session: {error}"))?;

    // Briefly observe for immediate startup failures (e.g. invalid config or
    // missing script) so the user gets immediate feedback in the popover.
    std::thread::sleep(EARLY_EXIT_CHECK_DELAY);
    match child.try_wait() {
        Ok(Some(status)) if !status.success() => {
            on_exit();
            return Err(match status.code() {
                Some(code) => format!("Session exited immediately with code {code}."),
                None => "Session exited immediately.".to_string(),
            });
        }
        Ok(Some(_)) => {
            on_exit();
            return Ok(());
        }
        Ok(None) | Err(_) => {}
    }

    let _ = std::thread::Builder::new()
        .name("lpm-sessions-relaunch-reap".to_string())
        .spawn(move || {
            let _ = child.wait();
            on_exit();
        });
    Ok(())
}

fn open_relaunch_log_stdio(root: &LpmRoot) -> (Stdio, Stdio) {
    let logs_dir = root.sessions_dir().join("logs");
    if ensure_private_directory(&logs_dir).is_err() {
        return (Stdio::null(), Stdio::null());
    }
    prune_old_logs(&logs_dir);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let log_path = logs_dir.join(format!("relaunch-{ts}-{:08x}.log", rand::random::<u32>()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    match options.open(&log_path) {
        Ok(file) => match file.try_clone() {
            Ok(err_file) => (Stdio::from(file), Stdio::from(err_file)),
            Err(_) => (Stdio::from(file), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

fn prune_old_logs(logs_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(logs_dir) else {
        return;
    };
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
            let modified = meta.modified().unwrap_or(UNIX_EPOCH);
            Some((modified, entry.path()))
        })
        .collect();
    if files.len() < MAX_RELAUNCH_LOG_FILES {
        return;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in files.into_iter().skip(MAX_RELAUNCH_LOG_FILES - 1) {
        let _ = std::fs::remove_file(path);
    }
}

/// Resolves a usable `PATH` for dev servers spawned from the menubar.
///
/// When the menubar was started by launchd at login, `PATH` is restricted to
/// `/usr/bin:/bin:/usr/sbin:/sbin` (missing Homebrew, nvm, bun, etc.). In that
/// case this probes the user's login shell once (bounded to 2s) and merges
/// standard macOS tool directories as fallback.
pub fn resolve_relaunch_path() -> String {
    if let Ok(current) = std::env::var("PATH")
        && !is_minimal_system_path(&current)
    {
        return current;
    }
    CACHED_LOGIN_PATH
        .get_or_init(|| {
            let home = crate::update::operating_system_home_dir()
                .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
            let probed = probe_login_shell_path(home.as_deref());
            let base = probed.as_deref().unwrap_or(DEFAULT_SYSTEM_PATH);
            merge_fallback_paths(base, home.as_deref())
        })
        .clone()
}

fn is_minimal_system_path(path: &str) -> bool {
    let mut non_empty = false;
    for entry in path.split(':').filter(|s| !s.is_empty()) {
        non_empty = true;
        if !matches!(entry, "/usr/bin" | "/bin" | "/usr/sbin" | "/sbin") {
            return false;
        }
    }
    !non_empty || true
}

fn probe_login_shell_path(home: Option<&Path>) -> Option<String> {
    #[cfg(unix)]
    {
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
            .stderr(Stdio::null());
        if let Some(home_dir) = home {
            cmd.env("HOME", home_dir);
        }
        if let Ok(user) = std::env::var("USER") {
            cmd.env("USER", user);
        }

        let mut child = cmd.spawn().ok()?;
        let stdout = child.stdout.take()?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.take(LOGIN_PATH_MAX_OUTPUT).read_to_end(&mut buf);
            let _ = tx.send(buf);
        });

        let deadline = Instant::now() + LOGIN_PATH_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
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
    #[cfg(not(unix))]
    {
        let _ = home;
        None
    }
}

#[cfg(unix)]
fn user_login_shell() -> Option<PathBuf> {
    if let Ok(shell) = std::env::var("SHELL") {
        let path = PathBuf::from(&shell);
        if path.is_absolute() && path.is_file() {
            return Some(path);
        }
    }
    for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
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
        for rel in [".lpm/bin", ".bun/bin", ".cargo/bin", ".local/bin"] {
            let candidate = home_dir.join(rel);
            if candidate.is_dir()
                && let Some(s) = candidate.to_str()
            {
                append_if_missing(s.to_string());
            }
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

    #[test]
    fn build_relaunch_args_validates_and_builds_dev_and_run_script_commands() {
        assert_eq!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: None,
                services: Vec::new(),
            })
            .unwrap(),
            vec!["dev", "--no-open"]
        );
        assert_eq!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: Some("staging".to_string()),
                services: Vec::new(),
            })
            .unwrap(),
            vec!["dev", "--no-open", "--env", "staging"]
        );
        assert_eq!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "dev".to_string(),
                environment: Some("development".to_string()),
            })
            .unwrap(),
            vec!["run", "--env", "development", "dev"]
        );

        // Flag injection and control chars must be rejected.
        assert!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "--all".to_string(),
                environment: None,
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::Dev {
                environment: Some("--evil".to_string()),
                services: Vec::new(),
            })
            .is_err()
        );
        assert!(
            build_relaunch_args(&RelaunchSpec::RunScript {
                script: "dev\nrm -rf /".to_string(),
                environment: None,
            })
            .is_err()
        );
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
    fn merge_fallback_paths_preserves_order_and_deduplicates() {
        let merged = merge_fallback_paths("/custom/bin:/usr/bin", None);
        let parts: Vec<&str> = merged.split(':').collect();
        assert_eq!(parts[0], "/custom/bin");
        assert_eq!(parts[1], "/usr/bin");
        assert!(parts.contains(&"/bin"));
        assert_eq!(parts.iter().filter(|p| **p == "/usr/bin").count(), 1);
    }
}
