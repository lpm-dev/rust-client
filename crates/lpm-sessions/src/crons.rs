//! Crons tab snapshot model, non-contending active-run probe, safe log reader,
//! and background CLI helpers for the macOS menubar.

use crate::label::LabelCache;
use jiff::tz::TimeZone;
use lpm_common::LpmRoot;
use lpm_cron::{CronStore, JobHealthState, JobScope, RunStatus};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PID_FILE_BYTES: u64 = 64;
const MAX_LOG_READ_BYTES: u64 = 64 * 1024;
const MAX_CLI_PIPE_BYTES: u64 = 64 * 1024;
const CRON_TOGGLE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronLastRun {
    pub status: RunStatus,
    pub ended_at_utc: i64,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub log_file: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronJobItem {
    pub id: String,
    pub name: String,
    pub project_label: String,
    pub project_dir: Option<PathBuf>,
    pub schedule_description: String,
    pub enabled: bool,
    pub state: JobHealthState,
    pub is_running: bool,
    pub next_fire_utc: Option<i64>,
    pub last_run: Option<CronLastRun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronTabSnapshot {
    pub jobs: Vec<CronJobItem>,
    pub dispatcher_stalled: bool,
    pub observed_at_utc: i64,
}

impl CronTabSnapshot {
    pub fn active_count(&self) -> usize {
        self.jobs.iter().filter(|job| job.enabled).count()
    }
}

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Loads all registered cron jobs from `root` using `lpm-cron` and resolves
/// friendly project labels via `labels` plus non-contending live PID probes.
pub fn load_crons_snapshot(
    root: &LpmRoot,
    labels: &mut LabelCache,
    now_utc: i64,
) -> Result<CronTabSnapshot, String> {
    let store = CronStore::new(root.root());
    let snapshot = lpm_cron::build_snapshot(&store, None, now_utc, &TimeZone::system())
        .map_err(|error| lpm_common::sanitize_server_text(&error.to_string(), 200))?;

    let locks_dir = store.locks_dir();
    let mut jobs = Vec::with_capacity(snapshot.jobs.len());
    for view in snapshot.jobs {
        let (project_label, project_dir) = match &view.job.scope {
            JobScope::Global => ("Global".to_string(), None),
            JobScope::Project { root, .. } => {
                let label = labels.label(root);
                (label.name, Some(root.clone()))
            }
        };
        let is_running = is_job_running(&locks_dir, &view.job.id);
        let last_run = view.last_run.map(|run| CronLastRun {
            status: run.status,
            ended_at_utc: run.ended_at_utc,
            duration_ms: run.duration_ms,
            exit_code: run.exit_code,
            log_file: run.log_file.filter(|f| is_safe_single_component(f)),
            message: run
                .message
                .map(|m| lpm_common::sanitize_server_text(&m, 400))
                .filter(|m| !m.is_empty()),
        });
        jobs.push(CronJobItem {
            id: view.job.id,
            name: lpm_common::sanitize_server_text(&view.job.name, 80),
            project_label,
            project_dir,
            schedule_description: lpm_common::sanitize_server_text(&view.schedule_description, 80),
            enabled: view.job.enabled,
            state: view.state,
            is_running,
            next_fire_utc: view.next_fire_utc,
            last_run,
        });
    }

    Ok(CronTabSnapshot {
        jobs,
        dispatcher_stalled: snapshot.dispatcher_stalled,
        observed_at_utc: now_utc,
    })
}

/// Non-contending running probe: checks whether `<locks_dir>/<job_id>.pid`
/// exists as a regular file and its recorded PID is still alive.
fn is_job_running(locks_dir: &Path, job_id: &str) -> bool {
    if !is_safe_single_component(job_id) {
        return false;
    }
    let pid_path = locks_dir.join(format!("{job_id}.pid"));
    let Ok(Some(bytes)) = lpm_common::read_capped_state_file(&pid_path, MAX_PID_FILE_BYTES) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(pid) = text.trim().parse::<u32>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    lpm_runner::ports::process_liveness(pid) == Some(true)
}

/// Safely reads up to the final `MAX_LOG_READ_BYTES` from a job's log file,
/// rejecting symlinks, non-regular files, and path traversal components.
pub fn read_cron_log_content(
    root: &LpmRoot,
    job_id: &str,
    log_file: &str,
) -> Result<(String, PathBuf), String> {
    if !is_safe_single_component(job_id) || !is_safe_single_component(log_file) {
        return Err("Invalid cron log path.".to_string());
    }
    let store = CronStore::new(root.root());
    let logs_root = store.logs_dir();
    let job_dir = store.job_logs_dir(job_id);
    let path = job_dir.join(log_file);

    let canonical_logs_root = std::fs::canonicalize(&logs_root)
        .map_err(|_| "The log file for this run is no longer on disk.".to_string())?;
    let canonical_job_dir = std::fs::canonicalize(&job_dir)
        .map_err(|_| "The log file for this run is no longer on disk.".to_string())?;
    if !canonical_job_dir.starts_with(&canonical_logs_root) {
        return Err("Invalid cron log path.".to_string());
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match open_opts.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("The log file for this run is no longer on disk.".to_string());
        }
        Err(error) => return Err(format!("Could not read cron log: {error}")),
    };
    let meta = file
        .metadata()
        .map_err(|error| format!("Could not read cron log: {error}"))?;
    if !meta.is_file() {
        return Err("Cron log path is not a regular file.".to_string());
    }
    let total_len = meta.len();
    let truncated_head = total_len > MAX_LOG_READ_BYTES;
    if truncated_head {
        let _ = file.seek(SeekFrom::Start(total_len - MAX_LOG_READ_BYTES));
    }
    let mut bytes = Vec::with_capacity(total_len.min(MAX_LOG_READ_BYTES) as usize);
    file.take(MAX_LOG_READ_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read cron log: {error}"))?;
    let raw = String::from_utf8_lossy(&bytes);
    let mut cleaned = sanitize_multiline_log(&raw, 12_000);
    if truncated_head && !cleaned.starts_with("…\n") {
        cleaned = format!("…\n{cleaned}");
    }
    Ok((cleaned, path))
}

fn sanitize_multiline_log(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch == '\n' || ch == '\t' || (!ch.is_control() && !is_bidi_control(ch)) {
            out.push(ch);
        }
    }
    let total = out.chars().count();
    if total <= max_chars {
        out
    } else {
        let skip = total - max_chars;
        let tail: String = out.chars().skip(skip).collect();
        format!("…\n{tail}")
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

pub fn is_safe_single_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\\')
        && !value.bytes().any(|b| b == 0 || b.is_ascii_control())
}

/// Pauses or resumes a cron job by spawning `<lpm> cron pause|resume <job_id> --json`
/// off the main thread.
pub fn toggle_cron_enabled(root: &LpmRoot, job_id: &str, enable: bool) -> Result<(), String> {
    if !is_safe_single_component(job_id) {
        return Err("Invalid cron job ID.".to_string());
    }
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("cron")
        .arg(if enable { "resume" } else { "pause" })
        .arg(job_id)
        .arg("--json")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) =
        run_with_timeout_and_capped_output(command, CRON_TOGGLE_TIMEOUT, "updating cron job state")?;

    if status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim())
        && let Some(err) = json.get("error").and_then(|v| v.as_str())
    {
        return Err(lpm_common::sanitize_server_text(err, 200));
    }
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    if !stderr.trim().is_empty() {
        return Err(lpm_common::sanitize_server_text(stderr.trim(), 200));
    }
    Err("Could not update cron job state.".to_string())
}

/// Runs `command` with piped stdout/stderr drained concurrently (so verbose
/// output can never fill OS pipe buffers and deadlock before `timeout`).
pub(crate) fn run_with_timeout_and_capped_output(
    mut command: Command,
    timeout: Duration,
    action_label: &str,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("Could not start {action_label}: {error}"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || drain_capped(stdout_pipe, MAX_CLI_PIPE_BYTES));
    let stderr_reader = std::thread::spawn(move || drain_capped(stderr_pipe, MAX_CLI_PIPE_BYTES));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("Timed out {action_label}."));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("Failed waiting while {action_label}: {error}"));
            }
        }
    };
    let stdout_bytes = stdout_reader.join().unwrap_or_default();
    let stderr_bytes = stderr_reader.join().unwrap_or_default();
    Ok((status, stdout_bytes, stderr_bytes))
}

fn drain_capped(pipe: Option<impl Read>, cap: u64) -> Vec<u8> {
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let _ = (&mut pipe).take(cap).read_to_end(&mut out);
    // Keep draining any remaining bytes into a tiny scratch buffer so a child
    // writing past `cap` never blocks on SIGPIPE/EPIPE or a full pipe.
    let mut sink = [0u8; 4096];
    while let Ok(n) = pipe.read(&mut sink) {
        if n == 0 {
            break;
        }
    }
    out
}

/// Spawns a detached manual cron execution (`lpm internal-cron-run`) without
/// blocking the menubar process.
pub fn trigger_cron_run_detached(root: &LpmRoot, job_id: &str, now_utc: i64) -> Result<(), String> {
    if !is_safe_single_component(job_id) {
        return Err("Invalid cron job ID.".to_string());
    }
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("internal-cron-run")
        .arg("--home")
        .arg(root.root())
        .arg("--id")
        .arg(job_id)
        .arg("--slot")
        .arg(now_utc.to_string())
        .arg("--trigger")
        .arg("manual")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid()` is async-signal-safe and detaches the manual run
        // from the menubar session so it survives menu exit cleanly.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    command
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not start cron run: {error}"))
}

/// Formats a future scheduled fire timestamp as `"Next in 11 min"`, `"Next in 2 h"`, etc.
pub fn format_future_relative(target_utc: i64, now_utc: i64) -> String {
    let diff = target_utc.saturating_sub(now_utc);
    if diff <= 0 {
        return "Due now".to_string();
    }
    if diff < 60 {
        return "Next in <1 min".to_string();
    }
    let mins = (diff + 30) / 60;
    if mins < 60 {
        return format!("Next in {mins} min");
    }
    let hours = (diff + 1800) / 3600;
    if hours < 48 {
        return format!("Next in {hours} h");
    }
    let days = (diff + 43_200) / 86_400;
    format!("Next in {days} d")
}

/// Formats a past failure timestamp as `"Failed 16 h ago"`, `"Failed 5 min ago"`, etc.
pub fn format_failed_relative(ended_utc: i64, now_utc: i64) -> String {
    let diff = now_utc.saturating_sub(ended_utc).max(0);
    if diff < 60 {
        return "Failed just now".to_string();
    }
    let mins = diff / 60;
    if mins < 60 {
        return format!("Failed {mins} min ago");
    }
    let hours = diff / 3600;
    if hours < 48 {
        return format!("Failed {hours} h ago");
    }
    let days = diff / 86_400;
    format!("Failed {days} d ago")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_future_relative_formats_due_minutes_hours_and_days() {
        assert_eq!(format_future_relative(1000, 1000), "Due now");
        assert_eq!(format_future_relative(1030, 1000), "Next in <1 min");
        assert_eq!(format_future_relative(1000 + 11 * 60, 1000), "Next in 11 min");
        assert_eq!(format_future_relative(1000 + 3 * 3600, 1000), "Next in 3 h");
        assert_eq!(format_future_relative(1000 + 3 * 86_400, 1000), "Next in 3 d");
    }

    #[test]
    fn format_failed_relative_formats_just_now_minutes_hours_and_days() {
        assert_eq!(format_failed_relative(1000, 1030), "Failed just now");
        assert_eq!(format_failed_relative(1000, 1000 + 5 * 60), "Failed 5 min ago");
        assert_eq!(format_failed_relative(1000, 1000 + 16 * 3600), "Failed 16 h ago");
        assert_eq!(format_failed_relative(1000, 1000 + 3 * 86_400), "Failed 3 d ago");
    }

    #[test]
    fn is_safe_single_component_rejects_traversal_separators_and_controls() {
        assert!(is_safe_single_component("run_20261217.log"));
        assert!(is_safe_single_component("abc123def456"));
        assert!(!is_safe_single_component(""));
        assert!(!is_safe_single_component("."));
        assert!(!is_safe_single_component(".."));
        assert!(!is_safe_single_component("../etc/passwd"));
        assert!(!is_safe_single_component("sub/file.log"));
        assert!(!is_safe_single_component("sub\\file.log"));
        assert!(!is_safe_single_component("bad\nname"));
    }

    #[test]
    fn read_cron_log_content_rejects_traversal_and_reads_regular_log_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let store = CronStore::new(root.root());
        let job_dir = store.job_logs_dir("job123");
        std::fs::create_dir_all(&job_dir).unwrap();
        std::fs::write(job_dir.join("run1.log"), "line 1\nerror: boom\n").unwrap();

        let (content, path) = read_cron_log_content(&root, "job123", "run1.log").unwrap();
        assert_eq!(content, "line 1\nerror: boom\n");
        assert!(path.ends_with("run1.log"));

        assert!(read_cron_log_content(&root, "../escape", "run1.log").is_err());
        assert!(read_cron_log_content(&root, "job123", "../run1.log").is_err());
    }

    #[test]
    fn read_cron_log_content_tails_large_files_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let store = CronStore::new(root.root());
        let job_dir = store.job_logs_dir("job123");
        std::fs::create_dir_all(&job_dir).unwrap();

        let big_log = format!("{}FINAL_MARKER\n", "a".repeat(80 * 1024));
        std::fs::write(job_dir.join("big.log"), big_log).unwrap();
        let (content, _) = read_cron_log_content(&root, "job123", "big.log").unwrap();
        assert!(content.starts_with("…\n"));
        assert!(content.ends_with("FINAL_MARKER\n"));

        #[cfg(unix)]
        {
            let outside = dir.path().join("secret.txt");
            std::fs::write(&outside, "top-secret").unwrap();
            std::os::unix::fs::symlink(&outside, job_dir.join("link.log")).unwrap();
            assert!(read_cron_log_content(&root, "job123", "link.log").is_err());
        }
    }

    #[test]
    fn is_job_running_checks_live_pid_and_ignores_stale_or_invalid_pid_files() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path();

        assert!(!is_job_running(locks, "missing"));

        std::fs::write(locks.join("bad.pid"), "not-a-pid").unwrap();
        assert!(!is_job_running(locks, "bad"));

        std::fs::write(locks.join("self.pid"), std::process::id().to_string()).unwrap();
        assert!(is_job_running(locks, "self"));
    }
}
