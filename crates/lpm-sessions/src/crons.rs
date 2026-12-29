//! Crons tab snapshot model, non-contending active-run probe, safe log reader,
//! and background CLI helpers for the macOS menubar.

use crate::label::LabelCache;
use jiff::tz::TimeZone;
use lpm_common::LpmRoot;
use lpm_cron::{CronStore, JobHealthState, JobScope, RunStatus, RunTrigger};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PID_FILE_BYTES: u64 = 64;
const MAX_LOG_READ_BYTES: u64 = 64 * 1024;
const MAX_CLI_PIPE_BYTES: u64 = 64 * 1024;
const CRON_TOGGLE_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_DRAIN_AFTER_KILL_TIMEOUT: Duration = Duration::from_millis(200);
const PIPE_DRAIN_AFTER_EXIT_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(target_os = "macos")]
const PID_START_MTIME_TOLERANCE_SECS: u64 = 2;

/// Maximum number of recent completed cron executions shown across all jobs
/// in the Crons tab disclosure section.
pub const MAX_RECENT_COMPLETED_CRONS: usize = 10;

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
pub struct RecentCronRun {
    pub run_id: String,
    pub job_id: String,
    pub job_name: String,
    pub project_label: String,
    pub status: RunStatus,
    pub trigger: RunTrigger,
    pub started_at_utc: i64,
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
    pub recent_runs: Vec<RecentCronRun>,
    pub dispatcher_stalled: bool,
    pub observed_at_utc: i64,
}

impl CronTabSnapshot {
    pub fn active_count(&self) -> usize {
        self.jobs.iter().filter(|job| job.enabled).count()
    }

    /// Compares visible job state, recent completed runs, and each rendered
    /// relative-time label, so routine heartbeat ticks do not rebuild the UI
    /// while countdowns and relative ages stay unchanged, yet refreshes still
    /// update when a visible relative timestamp rolls over.
    pub fn same_visible_content(&self, other: &Self) -> bool {
        self.same_visible_content_with_recent(other, true)
    }

    /// Like [`same_visible_content`](Self::same_visible_content), skipping
    /// per-row recent-run relative-age comparisons while the disclosure section
    /// is collapsed so hidden minute rollovers never trigger unnecessary UI
    /// rebuilds.
    pub fn same_visible_content_with_recent(&self, other: &Self, recent_expanded: bool) -> bool {
        if self.dispatcher_stalled != other.dispatcher_stalled
            || self.jobs.len() != other.jobs.len()
            || self.recent_runs.len() != other.recent_runs.len()
        {
            return false;
        }
        let jobs_match = self.jobs.iter().zip(&other.jobs).all(|(a, b)| {
            a == b
                && job_relative_status_text(a, self.observed_at_utc)
                    == job_relative_status_text(b, other.observed_at_utc)
        });
        if !jobs_match || !recent_expanded {
            return jobs_match;
        }
        self.recent_runs
            .iter()
            .zip(&other.recent_runs)
            .all(|(a, b)| {
                a == b
                    && format_past_relative(a.ended_at_utc, self.observed_at_utc)
                        == format_past_relative(b.ended_at_utc, other.observed_at_utc)
            })
    }
}

/// Returns `true` for statuses that represent an executed/attempted run rather
/// than a skipped scheduling slot.
pub fn is_completed_run_status(status: RunStatus) -> bool {
    status.is_completed()
}

fn job_relative_status_text(job: &CronJobItem, observed_at_utc: i64) -> Option<String> {
    if job.is_running || !job.enabled || job.state == JobHealthState::Paused {
        return None;
    }
    if job.state == JobHealthState::Failing
        && let Some(run) = job.last_run.as_ref().filter(|run| {
            matches!(
                run.status,
                RunStatus::Failed
                    | RunStatus::TimedOut
                    | RunStatus::SpawnFailed
                    | RunStatus::SecretsLocked
                    | RunStatus::EnvUnresolvable
            )
        })
    {
        return Some(format_failed_relative(run.ended_at_utc, observed_at_utc));
    }
    if job.state == JobHealthState::Active {
        return job
            .next_fire_utc
            .map(|next| format_future_relative(next, observed_at_utc));
    }
    None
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
    let (snapshot, mut raw_recent) = lpm_cron::build_snapshot_with_recent_runs(
        &store,
        None,
        now_utc,
        &TimeZone::system(),
        MAX_RECENT_COMPLETED_CRONS,
    )
    .map_err(|error| lpm_common::sanitize_server_text(&error.to_string(), 200))?;

    let locks_dir = store.locks_dir();
    let mut jobs = Vec::with_capacity(snapshot.jobs.len());
    let mut job_meta: HashMap<String, (String, String)> =
        HashMap::with_capacity(snapshot.jobs.len());
    for view in snapshot.jobs {
        let (project_label, project_dir) = match &view.job.scope {
            JobScope::Global => ("Global".to_string(), None),
            JobScope::Project { root, .. } => {
                let label = labels.label(root);
                (label.name, Some(root.clone()))
            }
        };
        let sanitized_name = lpm_common::sanitize_server_text(&view.job.name, 80);
        job_meta.insert(
            view.job.id.clone(),
            (sanitized_name.clone(), project_label.clone()),
        );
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
            name: sanitized_name,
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

    raw_recent.retain(|run| run.status.is_completed() && job_meta.contains_key(&run.job_id));
    raw_recent.sort_by(|a, b| a.cmp_recent_desc(b, now_utc));
    raw_recent.truncate(MAX_RECENT_COMPLETED_CRONS);

    let recent_runs = raw_recent
        .into_iter()
        .filter_map(|run| {
            let (job_name, project_label) = job_meta.get(&run.job_id)?;
            Some(RecentCronRun {
                run_id: lpm_common::sanitize_server_text(&run.run_id, 80),
                job_id: run.job_id,
                job_name: job_name.clone(),
                project_label: project_label.clone(),
                status: run.status,
                trigger: run.trigger,
                started_at_utc: run.started_at_utc,
                ended_at_utc: run.ended_at_utc,
                duration_ms: run.duration_ms,
                exit_code: run.exit_code,
                log_file: run.log_file.filter(|f| is_safe_single_component(f)),
                message: run
                    .message
                    .map(|m| lpm_common::sanitize_server_text(&m, 400))
                    .filter(|m| !m.is_empty()),
            })
        })
        .collect();

    Ok(CronTabSnapshot {
        jobs,
        recent_runs,
        dispatcher_stalled: snapshot.dispatcher_stalled,
        observed_at_utc: now_utc,
    })
}

/// Non-contending running probe: reads `<locks_dir>/<job_id>.pid` without
/// following symlinks or blocking on FIFOs, then verifies the recorded PID
/// belongs to a live, non-zombie process owned by the current user that started
/// no later than the PID file's modification time.
fn is_job_running(locks_dir: &Path, job_id: &str) -> bool {
    if !is_safe_single_component(job_id) {
        return false;
    }
    let pid_path = locks_dir.join(format!("{job_id}.pid"));
    let Ok((bytes, metadata)) =
        lpm_common::read_file_capped_unlinked(&pid_path, MAX_PID_FILE_BYTES)
    else {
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
    let pid_mtime_secs = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    is_owned_live_pid(pid, pid_mtime_secs)
}

#[cfg(target_os = "macos")]
fn is_owned_live_pid(pid: u32, pid_mtime_secs: Option<u64>) -> bool {
    const MACOS_SZOMB: u32 = 5;

    let Ok(raw_pid) = libc::c_int::try_from(pid) else {
        return false;
    };
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let expected = match libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()) {
        Ok(size) => size,
        Err(_) => return false,
    };
    // SAFETY: `info` points to writable memory of exactly `expected` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            raw_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected,
        )
    };
    if written != expected {
        return false;
    }
    // SAFETY: `proc_pidinfo` initialized the full `proc_bsdinfo` struct.
    let info = unsafe { info.assume_init() };
    if info.pbi_status == MACOS_SZOMB {
        return false;
    }
    // SAFETY: `geteuid` has no preconditions.
    let current_uid = unsafe { libc::geteuid() };
    if info.pbi_uid != current_uid {
        return false;
    }
    if let Some(mtime_secs) = pid_mtime_secs
        && info.pbi_start_tvsec > mtime_secs.saturating_add(PID_START_MTIME_TOLERANCE_SECS)
    {
        return false;
    }
    true
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_owned_live_pid(pid: u32, _pid_mtime_secs: Option<u64>) -> bool {
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only checks existence and permission; `EPERM` means a
    // foreign-UID process recycled the PID and is explicitly treated as false.
    unsafe { libc::kill(raw, 0) == 0 }
}

#[cfg(not(unix))]
fn is_owned_live_pid(pid: u32, _pid_mtime_secs: Option<u64>) -> bool {
    lpm_runner::ports::process_liveness(pid) == Some(true)
}

/// Safely reads up to the final `MAX_LOG_READ_BYTES` from a job's log file
/// using descriptor-relative `openat` with `O_NOFOLLOW` on every segment
/// (`cron` → `logs` → `job_id` → `log_file`).
pub fn read_cron_log_content(
    root: &LpmRoot,
    job_id: &str,
    log_file: &str,
) -> Result<(String, PathBuf), String> {
    let (mut file, verified_path) = open_cron_log_strict(root, job_id, log_file)?;
    let meta = file
        .metadata()
        .map_err(|error| format!("Could not read cron log: {error}"))?;
    if !meta.is_file() {
        return Err("Cron log path is not a regular file.".to_string());
    }

    let total_len = meta.len();
    let mut truncated_head = total_len > MAX_LOG_READ_BYTES;
    if truncated_head {
        let _ = file.seek(SeekFrom::Start(total_len - MAX_LOG_READ_BYTES));
    }
    let mut bytes = Vec::with_capacity(total_len.min(MAX_LOG_READ_BYTES) as usize);
    (&mut file)
        .take(MAX_LOG_READ_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read cron log: {error}"))?;
    if bytes.is_empty() && truncated_head {
        // File was truncated or rotated between metadata and seek; read from start.
        truncated_head = false;
        let _ = file.seek(SeekFrom::Start(0));
        (&mut file)
            .take(MAX_LOG_READ_BYTES)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Could not read cron log: {error}"))?;
    }

    let slice = if truncated_head {
        trim_partial_utf8_and_first_line(&bytes)
    } else {
        &bytes[..]
    };
    let raw = String::from_utf8_lossy(slice);
    let mut cleaned = sanitize_multiline_log(&raw, 12_000);
    if truncated_head && !cleaned.starts_with("…\n") {
        cleaned = format!("…\n{cleaned}");
    }
    Ok((cleaned, verified_path))
}

/// Loads log viewer text for a cron run, falling back to the sanitized
/// `fallback_message` when the log file is empty, absent, or was pruned
/// (e.g. `SpawnFailed` creates an empty log file before exec fails).
pub fn load_cron_log_view_content(
    root: &LpmRoot,
    job_id: &str,
    log_file: Option<&str>,
    fallback_message: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let clean_fallback = fallback_message
        .map(|m| lpm_common::sanitize_server_text(m, 400))
        .filter(|m| !m.is_empty());

    match log_file {
        Some(file) => match read_cron_log_content(root, job_id, file) {
            Ok((content, _)) => {
                if content.trim().is_empty()
                    && let Some(msg) = clean_fallback
                {
                    Ok((msg, Some(file.to_string())))
                } else {
                    Ok((content, Some(file.to_string())))
                }
            }
            Err(error) => {
                if let Some(msg) = clean_fallback {
                    Ok((format!("{msg}\n\n({error})"), None))
                } else {
                    Err(error)
                }
            }
        },
        None => Ok((
            clean_fallback.unwrap_or_else(|| {
                "No log file was saved for this run (log policy may be metadata_only).".to_string()
            }),
            None,
        )),
    }
}

/// Verifies that `cron/logs/<job_id>/<log_file>` is a non-symlink regular file
/// strictly inside `root`'s cron logs hierarchy before revealing it in Finder.
pub fn verify_cron_log_for_reveal(
    root: &LpmRoot,
    job_id: &str,
    log_file: &str,
) -> Result<PathBuf, String> {
    let (file, path) = open_cron_log_strict(root, job_id, log_file)?;
    let meta = file
        .metadata()
        .map_err(|_| "The log file no longer exists.".to_string())?;
    if !meta.is_file() {
        return Err("The log file is not a regular file.".to_string());
    }
    Ok(path)
}

#[cfg(unix)]
fn open_cron_log_strict(
    root: &LpmRoot,
    job_id: &str,
    log_file: &str,
) -> Result<(std::fs::File, PathBuf), String> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;

    if !is_safe_single_component(job_id) || !is_safe_single_component(log_file) {
        return Err("Invalid cron log path.".to_string());
    }

    struct RawFdGuard(libc::c_int);
    impl Drop for RawFdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: owns an open file descriptor.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    fn open_dir_at(dirfd: libc::c_int, name: &str) -> Result<RawFdGuard, io::Error> {
        let c_name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path component"))?;
        let flags = libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC;
        // SAFETY: `c_name` is a valid NUL-terminated string and `dirfd` is a live directory fd.
        let fd = unsafe { libc::openat(dirfd, c_name.as_ptr(), flags) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(RawFdGuard(fd))
        }
    }

    let root_c = CString::new(root.root().as_os_str().as_encoded_bytes())
        .map_err(|_| "Invalid LPM home path.".to_string())?;
    // SAFETY: `root_c` is a valid NUL-terminated path string.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err("The log file for this run is no longer on disk.".to_string());
    }
    let root_guard = RawFdGuard(root_fd);

    let map_step_err = |error: io::Error| -> String {
        if error.kind() == io::ErrorKind::NotFound {
            "The log file for this run is no longer on disk.".to_string()
        } else if error.raw_os_error() == Some(libc::ELOOP)
            || error.raw_os_error() == Some(libc::ENOTDIR)
        {
            "Invalid cron log path.".to_string()
        } else {
            format!("Could not read cron log: {error}")
        }
    };

    let cron_fd = open_dir_at(root_guard.0, "cron").map_err(map_step_err)?;
    let logs_fd = open_dir_at(cron_fd.0, "logs").map_err(map_step_err)?;
    let job_fd = open_dir_at(logs_fd.0, job_id).map_err(map_step_err)?;

    let c_leaf = CString::new(log_file).map_err(|_| "Invalid cron log path.".to_string())?;
    // SAFETY: `job_fd.0` is an open directory descriptor verified step-by-step without symlinks.
    let file_fd = unsafe {
        libc::openat(
            job_fd.0,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        return Err(map_step_err(io::Error::last_os_error()));
    }
    // SAFETY: `file_fd` is a newly opened descriptor exclusively owned by `File`.
    let file = unsafe { std::fs::File::from_raw_fd(file_fd) };
    let verified_path = CronStore::new(root.root())
        .job_logs_dir(job_id)
        .join(log_file);
    Ok((file, verified_path))
}

#[cfg(not(unix))]
fn open_cron_log_strict(
    root: &LpmRoot,
    job_id: &str,
    log_file: &str,
) -> Result<(std::fs::File, PathBuf), String> {
    if !is_safe_single_component(job_id) || !is_safe_single_component(log_file) {
        return Err("Invalid cron log path.".to_string());
    }
    let path = CronStore::new(root.root())
        .job_logs_dir(job_id)
        .join(log_file);
    let file = lpm_common::open_nofollow(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            "The log file for this run is no longer on disk.".to_string()
        } else {
            format!("Could not read cron log: {error}")
        }
    })?;
    Ok((file, path))
}

pub(crate) fn trim_partial_utf8_and_first_line(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < bytes.len() && start < 4 && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    let tail = &bytes[start..];
    if let Some(nl) = tail.iter().take(256).position(|&b| b == b'\n')
        && nl + 1 < tail.len()
    {
        return &tail[nl + 1..];
    }
    tail
}

pub(crate) fn sanitize_multiline_log(raw: &str, max_chars: usize) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let stripped = lpm_common::sanitize_terminal_multiline(&normalized);
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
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

pub(crate) fn package_manager_launcher_path(root: Option<&LpmRoot>) -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(root) = root {
        dirs.push(root.root().join("bin"));
    }
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    dirs.push(PathBuf::from("/usr/local/bin"));
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.push(home.join(".local/bin"));
        dirs.push(home.join(".cargo/bin"));
        dirs.push(home.join(".volta/bin"));
        dirs.push(home.join(".bun/bin"));
        dirs.push(home.join("Library/pnpm"));
    }
    dirs.extend([
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
        PathBuf::from("/usr/sbin"),
        PathBuf::from("/sbin"),
    ]);
    std::env::join_paths(dirs).unwrap_or_else(|_| {
        std::ffi::OsString::from("/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
    })
}

/// Pauses or resumes a cron job by spawning `<lpm> cron pause|resume -- <job_id> --json`
/// off the main and shared scan-worker threads.
pub fn toggle_cron_enabled(root: &LpmRoot, job_id: &str, enable: bool) -> Result<(), String> {
    if !is_safe_single_component(job_id) {
        return Err("Invalid cron job ID.".to_string());
    }
    let exe = crate::resolve_live_executable(Some(root))
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("cron")
        .arg(if enable { "resume" } else { "pause" })
        .arg("--json")
        .arg("--")
        .arg(job_id)
        .current_dir("/")
        .env("PATH", package_manager_launcher_path(Some(root)))
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) = run_with_timeout_and_capped_output(
        command,
        CRON_TOGGLE_TIMEOUT,
        "updating cron job state",
    )?;

    if status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim())
        && let Some(err) = crate::update::extract_json_error(&json)
    {
        return Err(err);
    }
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    if !stderr.trim().is_empty() {
        return Err(lpm_common::sanitize_server_text(stderr.trim(), 200));
    }
    Err("Could not update cron job state.".to_string())
}

/// Runs `command` in its own process group with piped stdout/stderr drained
/// concurrently. On timeout, kills the entire process group and bounds the
/// pipe-reader wait so a leaked descendant FD can never hang the caller.
pub(crate) fn run_with_timeout_and_capped_output(
    command: Command,
    timeout: Duration,
    action_label: &str,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    run_with_timeout_and_custom_cap(command, timeout, action_label, MAX_CLI_PIPE_BYTES)
}

/// Runs `command` in its own process group with piped stdout/stderr drained
/// concurrently up to `cap` bytes per stream. On timeout, gives the process
/// group a brief `SIGTERM` grace window before `SIGKILL` and bounds the
/// pipe-reader wait so a leaked descendant FD can never hang the caller.
pub(crate) fn run_with_timeout_and_custom_cap(
    mut command: Command,
    timeout: Duration,
    action_label: &str,
    cap: u64,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("Could not start {action_label}: {error}"))?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = stdout_tx.send(drain_capped(stdout_pipe, cap));
    });
    std::thread::spawn(move || {
        let _ = stderr_tx.send(drain_capped(stderr_pipe, cap));
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                terminate_then_kill_process_group(&mut child, child_pid);
                let _ = stdout_rx.recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT);
                let _ = stderr_rx.recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT);
                return Err(format!("Timed out {action_label}."));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(error) => {
                kill_process_group_or_child(&mut child, child_pid);
                let _ = child.wait();
                let _ = stdout_rx.recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT);
                let _ = stderr_rx.recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT);
                return Err(format!("Failed waiting while {action_label}: {error}"));
            }
        }
    };
    let post_exit_budget = deadline
        .saturating_duration_since(Instant::now())
        .clamp(PIPE_DRAIN_AFTER_KILL_TIMEOUT, PIPE_DRAIN_AFTER_EXIT_TIMEOUT);
    let stdout_bytes = match stdout_rx.recv_timeout(post_exit_budget) {
        Ok(bytes) => bytes,
        Err(_) => {
            kill_process_group_or_child(&mut child, child_pid);
            stdout_rx
                .recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT)
                .unwrap_or_default()
        }
    };
    let stderr_bytes = match stderr_rx.recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT) {
        Ok(bytes) => bytes,
        Err(_) => {
            kill_process_group_or_child(&mut child, child_pid);
            stderr_rx
                .recv_timeout(PIPE_DRAIN_AFTER_KILL_TIMEOUT)
                .unwrap_or_default()
        }
    };
    Ok((status, stdout_bytes, stderr_bytes))
}

fn terminate_then_kill_process_group(child: &mut std::process::Child, child_pid: u32) {
    #[cfg(unix)]
    if let Ok(pgid) = libc::pid_t::try_from(child_pid)
        && pgid > 1
    {
        // SAFETY: `child` was spawned with `process_group(0)`.
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }
        let grace = Instant::now() + Duration::from_millis(500);
        while Instant::now() < grace {
            // Observe exit with `WNOWAIT` so the leader stays unreaped and its
            // PGID cannot be recycled before the final group `SIGKILL`.
            // SAFETY: Zeroed `siginfo_t` is valid output storage for `waitid`.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: `child` is our owned child process and `WNOWAIT` leaves it unreaped.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child_pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            // SAFETY: `waitid` returned 0, so `info` holds populated signal metadata.
            if rc == 0 && unsafe { info.si_pid() } == pgid {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    // Always follow up with `SIGKILL` to the entire process group so descendants
    // that trap or ignore `SIGTERM` cannot survive after the leader exits.
    kill_process_group_or_child(child, child_pid);
    let _ = child.wait();
}

#[cfg_attr(not(unix), expect(unused_variables))]
fn kill_process_group_or_child(child: &mut std::process::Child, child_pid: u32) {
    #[cfg(unix)]
    if let Ok(pgid) = libc::pid_t::try_from(child_pid)
        && pgid > 1
    {
        // SAFETY: `child` was spawned with `process_group(0)`, so `-pgid`
        // addresses only its own process group.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

fn drain_capped(pipe: Option<impl Read>, cap: u64) -> Vec<u8> {
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let cap = cap as usize;
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

/// Spawns a detached manual cron execution (`lpm internal-cron-run`) without
/// blocking the menubar process, and reaps the child asynchronously so manual
/// runs never accumulate zombie processes. Calls `on_exit` once the child exits.
pub fn trigger_cron_run_detached(
    root: &LpmRoot,
    job_id: &str,
    now_utc: i64,
    on_exit: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    if !is_safe_single_component(job_id) {
        return Err("Invalid cron job ID.".to_string());
    }
    let exe = crate::resolve_live_executable(Some(root))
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
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let child = command
        .spawn()
        .map_err(|error| format!("Could not start cron run: {error}"))?;
    spawn_child_reaper(child, on_exit);
    Ok(())
}

fn spawn_child_reaper(mut child: std::process::Child, on_exit: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name("lpm-sessions-cron-reap".to_string())
        .spawn(move || {
            let _ = child.wait();
            on_exit();
        });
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

/// Formats a past timestamp as `"just now"`, `"4 min ago"`, `"16 h ago"`, or `"3 d ago"`.
pub fn format_past_relative(ended_utc: i64, now_utc: i64) -> String {
    let diff = now_utc.saturating_sub(ended_utc).max(0);
    if diff < 60 {
        return "just now".to_string();
    }
    let mins = diff / 60;
    if mins < 60 {
        return format!("{mins} min ago");
    }
    let hours = diff / 3600;
    if hours < 48 {
        return format!("{hours} h ago");
    }
    let days = diff / 86_400;
    format!("{days} d ago")
}

/// Formats a run duration compactly as `"<1 s"`, `"8 s"`, `"1 min 12 s"`, or `"2 h 5 min"`.
pub fn format_duration_compact(duration_ms: u64) -> String {
    let secs = duration_ms / 1000;
    if secs == 0 {
        return "<1 s".to_string();
    }
    if secs < 60 {
        return format!("{secs} s");
    }
    let mins = secs / 60;
    let rem_secs = secs % 60;
    if mins < 60 {
        return if rem_secs == 0 {
            format!("{mins} min")
        } else {
            format!("{mins} min {rem_secs} s")
        };
    }
    let hours = mins / 60;
    if hours > 999 {
        return ">999 h".to_string();
    }
    let rem_mins = mins % 60;
    if rem_mins == 0 {
        format!("{hours} h")
    } else {
        format!("{hours} h {rem_mins} min")
    }
}

/// Formats a past failure timestamp as `"Failed 16 h ago"`, `"Failed 5 min ago"`, etc.
pub fn format_failed_relative(ended_utc: i64, now_utc: i64) -> String {
    format!("Failed {}", format_past_relative(ended_utc, now_utc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_future_relative_formats_due_minutes_hours_and_days() {
        assert_eq!(format_future_relative(1000, 1000), "Due now");
        assert_eq!(format_future_relative(1030, 1000), "Next in <1 min");
        assert_eq!(
            format_future_relative(1000 + 11 * 60, 1000),
            "Next in 11 min"
        );
        assert_eq!(format_future_relative(1000 + 3 * 3600, 1000), "Next in 3 h");
        assert_eq!(
            format_future_relative(1000 + 3 * 86_400, 1000),
            "Next in 3 d"
        );
    }

    #[test]
    fn format_failed_relative_formats_just_now_minutes_hours_and_days() {
        assert_eq!(format_failed_relative(1000, 1030), "Failed just now");
        assert_eq!(
            format_failed_relative(1000, 1000 + 5 * 60),
            "Failed 5 min ago"
        );
        assert_eq!(
            format_failed_relative(1000, 1000 + 16 * 3600),
            "Failed 16 h ago"
        );
        assert_eq!(
            format_failed_relative(1000, 1000 + 3 * 86_400),
            "Failed 3 d ago"
        );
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

    #[cfg(unix)]
    #[test]
    fn read_cron_log_content_rejects_symlinked_intermediate_directories_and_leaf_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(outside.join("job123")).unwrap();
        std::fs::write(outside.join("job123").join("secret.log"), "secret-data").unwrap();

        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join("cron")).unwrap();
        let root = LpmRoot::from_dir(home.clone());

        std::os::unix::fs::symlink(&outside, home.join("cron").join("logs")).unwrap();
        assert!(
            read_cron_log_content(&root, "job123", "secret.log").is_err(),
            "symlinked cron/logs directory must not escape containment"
        );

        std::fs::remove_file(home.join("cron").join("logs")).unwrap();
        let job_dir = home.join("cron").join("logs").join("job123");
        std::fs::create_dir_all(&job_dir).unwrap();
        std::os::unix::fs::symlink(
            outside.join("job123").join("secret.log"),
            job_dir.join("link.log"),
        )
        .unwrap();
        assert!(read_cron_log_content(&root, "job123", "link.log").is_err());
    }

    #[test]
    fn read_cron_log_content_strips_ansi_sequences_and_tails_multibyte_utf8_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let store = CronStore::new(root.root());
        let job_dir = store.job_logs_dir("job123");
        std::fs::create_dir_all(&job_dir).unwrap();

        std::fs::write(
            job_dir.join("ansi.log"),
            "\x1b[31mError\x1b[0m\r\n\x1b]8;;https://example.com\x07link\x1b]8;;\x07\n",
        )
        .unwrap();
        let (cleaned, _) = read_cron_log_content(&root, "job123", "ansi.log").unwrap();
        assert_eq!(cleaned, "Error\nlink\n");

        let mut big_log = String::new();
        for _ in 0..2500 {
            big_log.push_str("héllo world line with utf8 🚀\n");
        }
        big_log.push_str("FINAL_MARKER\n");
        std::fs::write(job_dir.join("big.log"), big_log).unwrap();
        let (content, _) = read_cron_log_content(&root, "job123", "big.log").unwrap();
        assert!(content.starts_with("…\n"));
        assert!(!content.contains('\u{FFFD}'));
        assert!(content.ends_with("FINAL_MARKER\n"));
    }

    #[test]
    fn is_job_running_checks_live_pid_and_ignores_stale_invalid_and_fifo_pid_files() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path();

        assert!(!is_job_running(locks, "missing"));

        std::fs::write(locks.join("bad.pid"), "not-a-pid").unwrap();
        assert!(!is_job_running(locks, "bad"));

        std::fs::write(locks.join("self.pid"), std::process::id().to_string()).unwrap();
        assert!(is_job_running(locks, "self"));

        #[cfg(unix)]
        {
            let fifo = locks.join("fifo.pid");
            let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            // SAFETY: creating a temporary FIFO inside tempdir.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            assert!(!is_job_running(locks, "fifo"));
        }
    }

    #[test]
    fn cron_tab_snapshot_same_visible_content_tracks_relative_time_bucket_changes() {
        let job = CronJobItem {
            id: "j1".to_string(),
            name: "sync".to_string(),
            project_label: "Storefront".to_string(),
            project_dir: None,
            schedule_description: "Every hour".to_string(),
            enabled: true,
            state: JobHealthState::Active,
            is_running: false,
            next_fire_utc: Some(2000),
            last_run: None,
        };
        let a = CronTabSnapshot {
            jobs: vec![job.clone()],
            recent_runs: Vec::new(),
            dispatcher_stalled: false,
            observed_at_utc: 1000, // Next in 17 min
        };
        let b = CronTabSnapshot {
            jobs: vec![job.clone()],
            recent_runs: Vec::new(),
            dispatcher_stalled: false,
            observed_at_utc: 1005, // Still Next in 17 min
        };
        let c = CronTabSnapshot {
            jobs: vec![job],
            recent_runs: Vec::new(),
            dispatcher_stalled: false,
            observed_at_utc: 1120, // Now Next in 15 min
        };
        assert!(a.same_visible_content(&b));
        assert!(!a.same_visible_content(&c));

        let recent = RecentCronRun {
            run_id: "r1".to_string(),
            job_id: "job1".to_string(),
            job_name: "sync".to_string(),
            project_label: "App".to_string(),
            status: RunStatus::Succeeded,
            trigger: RunTrigger::Manual,
            started_at_utc: 950,
            ended_at_utc: 960,
            duration_ms: 8_000,
            exit_code: Some(0),
            log_file: Some("r1.log".to_string()),
            message: None,
        };
        let r_a = CronTabSnapshot {
            jobs: Vec::new(),
            recent_runs: vec![recent.clone()],
            dispatcher_stalled: false,
            observed_at_utc: 1000, // "just now" (40s)
        };
        let r_b = CronTabSnapshot {
            jobs: Vec::new(),
            recent_runs: vec![recent.clone()],
            dispatcher_stalled: false,
            observed_at_utc: 1010, // still "just now" (50s)
        };
        let r_c = CronTabSnapshot {
            jobs: Vec::new(),
            recent_runs: vec![recent],
            dispatcher_stalled: false,
            observed_at_utc: 1025, // now "1 min ago" (65s)
        };
        assert!(r_a.same_visible_content(&r_b));
        assert!(!r_a.same_visible_content(&r_c));
        // When the disclosure section is collapsed, hidden relative-age rollovers
        // must not force a popover rebuild while the count stays the same.
        assert!(r_a.same_visible_content_with_recent(&r_c, false));
    }

    #[test]
    fn format_duration_compact_formats_subsecond_seconds_minutes_and_hours() {
        assert_eq!(format_duration_compact(0), "<1 s");
        assert_eq!(format_duration_compact(999), "<1 s");
        assert_eq!(format_duration_compact(8_000), "8 s");
        assert_eq!(format_duration_compact(60_000), "1 min");
        assert_eq!(format_duration_compact(72_000), "1 min 12 s");
        assert_eq!(format_duration_compact(3_600_000), "1 h");
        assert_eq!(format_duration_compact(7_500_000), "2 h 5 min");
        assert_eq!(format_duration_compact(u64::MAX), ">999 h");
    }

    #[test]
    fn load_cron_log_view_content_falls_back_to_message_when_log_empty_or_missing() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let job_logs = CronStore::new(root.root()).job_logs_dir("job1");
        std::fs::create_dir_all(&job_logs).unwrap();

        // Empty log file (e.g. SpawnFailed created log before exec failed) uses fallback_message.
        std::fs::write(job_logs.join("empty.log"), b"").unwrap();
        let (content, file) = load_cron_log_view_content(
            &root,
            "job1",
            Some("empty.log"),
            Some("spawn failed: binary not found"),
        )
        .unwrap();
        assert_eq!(content, "spawn failed: binary not found");
        assert_eq!(file.as_deref(), Some("empty.log"));

        // Pruned/missing log file still shows the saved failure message instead of failing.
        let (content, file) = load_cron_log_view_content(
            &root,
            "job1",
            Some("pruned.log"),
            Some("timed out after 60s"),
        )
        .unwrap();
        assert!(content.contains("timed out after 60s"));
        assert_eq!(file, None);

        // Non-empty log file is returned directly.
        std::fs::write(job_logs.join("ok.log"), b"hello cron\n").unwrap();
        let (content, file) =
            load_cron_log_view_content(&root, "job1", Some("ok.log"), Some("fallback")).unwrap();
        assert_eq!(content, "hello cron\n");
        assert_eq!(file.as_deref(), Some("ok.log"));
    }

    #[test]
    fn load_crons_snapshot_merges_and_caps_recent_completed_runs_excluding_skips() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let store = CronStore::new(root.root());

        let job_a = lpm_cron::CronJob::new(
            "sync-inventory".to_string(),
            JobScope::Global,
            "*/15 * * * *".to_string(),
            None,
            lpm_cron::CronTarget::Exec {
                program: "/bin/echo".to_string(),
                args: vec!["ok".to_string()],
            },
            1_000,
        )
        .unwrap();
        let job_b = lpm_cron::CronJob::new(
            "rebuild-search".to_string(),
            JobScope::Global,
            "0 3 * * *".to_string(),
            None,
            lpm_cron::CronTarget::Exec {
                program: "/bin/echo".to_string(),
                args: vec!["ok".to_string()],
            },
            1_000,
        )
        .unwrap();
        let job_a_id = job_a.id.clone();
        let job_b_id = job_b.id.clone();
        store
            .update_registry(1_000, |registry| {
                registry.jobs.push(job_a);
                registry.jobs.push(job_b);
                Ok(())
            })
            .unwrap();

        // Append 7 completed runs on job-a (including equal-timestamp numeric PID tie-break
        // between 10608-999 and 10608-1000) and 5 on job-b.
        for i in 0..7_i64 {
            let (ended, started, run_id) = match i {
                5 => (10_608, 10_600, "10608-999".to_string()),
                6 => (10_608, 10_600, "10608-1000".to_string()),
                _ => (10_008 + i * 100, 10_000 + i * 100, format!("a-{i}")),
            };
            let record = lpm_cron::RunRecord {
                run_id,
                job_id: job_a_id.clone(),
                slot_utc: started,
                started_at_utc: started,
                ended_at_utc: ended,
                duration_ms: 8_000,
                exit_code: Some(0),
                signal: None,
                status: RunStatus::Succeeded,
                trigger: RunTrigger::Schedule,
                message: None,
                log_file: Some(format!("a-{i}.log")),
                lpm_version: "0.91.0".to_string(),
            };
            lpm_cron::append_run_record(&store.runs_dir(), &record).unwrap();
        }
        for i in 0..5_i64 {
            let record = lpm_cron::RunRecord {
                run_id: format!("b-{i}"),
                job_id: job_b_id.clone(),
                slot_utc: 10_050 + i * 100,
                started_at_utc: 10_050 + i * 100,
                ended_at_utc: 10_122 + i * 100,
                duration_ms: 72_000,
                exit_code: Some(if i == 4 { 1 } else { 0 }),
                signal: None,
                status: if i == 4 {
                    RunStatus::Failed
                } else {
                    RunStatus::Succeeded
                },
                trigger: if i == 3 {
                    RunTrigger::Manual
                } else {
                    RunTrigger::Schedule
                },
                message: (i == 4).then(|| "boom".to_string()),
                log_file: Some(if i == 4 {
                    "../escape.log".to_string()
                } else {
                    format!("b-{i}.log")
                }),
                lpm_version: "0.91.0".to_string(),
            };
            lpm_cron::append_run_record(&store.runs_dir(), &record).unwrap();
        }
        // All three skipped statuses at the very newest timestamps must be excluded.
        for (idx, skip_status) in [
            RunStatus::SkippedOverlap,
            RunStatus::SkippedProjectMissing,
            RunStatus::SkippedNeedsApproval,
        ]
        .into_iter()
        .enumerate()
        {
            let skipped = lpm_cron::RunRecord {
                run_id: format!("skip-{idx}"),
                job_id: job_a_id.clone(),
                slot_utc: 20_000 + idx as i64,
                started_at_utc: 20_000 + idx as i64,
                ended_at_utc: 20_000 + idx as i64,
                duration_ms: 0,
                exit_code: None,
                signal: None,
                status: skip_status,
                trigger: RunTrigger::Schedule,
                message: None,
                log_file: None,
                lpm_version: "0.91.0".to_string(),
            };
            lpm_cron::append_run_record(&store.runs_dir(), &skipped).unwrap();
        }

        let mut labels = LabelCache::default();
        let snap = load_crons_snapshot(&root, &mut labels, 12_000).unwrap();
        let ordered_ids: Vec<&str> = snap.recent_runs.iter().map(|r| r.run_id.as_str()).collect();
        assert_eq!(
            ordered_ids,
            vec![
                "10608-1000",
                "10608-999",
                "b-4",
                "b-3",
                "a-4",
                "b-2",
                "a-3",
                "b-1",
                "a-2",
                "b-0",
            ]
        );
        assert!(
            snap.recent_runs
                .iter()
                .all(|run| is_completed_run_status(run.status))
        );
        let b4 = snap
            .recent_runs
            .iter()
            .find(|r| r.run_id == "b-4")
            .expect("b-4 must be in top 10");
        assert_eq!(b4.status, RunStatus::Failed);
        assert_eq!(b4.message.as_deref(), Some("boom"));
        assert_eq!(
            b4.log_file, None,
            "path-traversal log_file must be stripped unconditionally"
        );
        let b3 = snap
            .recent_runs
            .iter()
            .find(|r| r.run_id == "b-3")
            .expect("b-3 must be in top 10");
        assert_eq!(b3.trigger, RunTrigger::Manual);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_process_group_and_does_not_block_on_descendant_pipes() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("sleep 5 & echo started; wait")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let started = Instant::now();
        let err = run_with_timeout_and_capped_output(
            cmd,
            Duration::from_millis(120),
            "test descendant command",
        )
        .unwrap_err();
        assert!(err.starts_with("Timed out"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout must not block waiting on grandchild holding stdout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_descendant_that_ignores_sigterm_after_leader_exits() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("child.pid");
        let script = format!(
            "(trap '' TERM; exec sleep 10) & echo $! > '{}'; trap 'exit 0' TERM; wait",
            pid_file.display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(&script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let started = Instant::now();
        let err = run_with_timeout_and_capped_output(
            cmd,
            Duration::from_millis(400),
            "test term-ignoring descendant",
        )
        .unwrap_err();
        assert!(err.starts_with("Timed out"));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout must kill term-ignoring descendant holding stdout"
        );

        let child_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // Give the OS a brief moment to complete SIGKILL teardown; treat Linux
        // unreaped zombies (`Z`) as terminated too.
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            // SAFETY: signal 0 only probes process existence.
            let alive = unsafe { libc::kill(child_pid, 0) } == 0;
            #[cfg(target_os = "linux")]
            let is_zombie = std::fs::read_to_string(format!("/proc/{child_pid}/stat"))
                .ok()
                .and_then(|stat| {
                    stat.rsplit_once(") ")
                        .map(|(_, rest)| rest.starts_with('Z'))
                })
                .unwrap_or(false);
            #[cfg(not(target_os = "linux"))]
            let is_zombie = false;
            if !alive || is_zombie {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "descendant PID {child_pid} survived process-group SIGKILL"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(unix)]
    #[test]
    fn spawn_child_reaper_reaps_child_and_notifies_on_exit() {
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (tx, rx) = mpsc::channel();
        spawn_child_reaper(child, move || {
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(3))
            .expect("reaper thread must notify after child exits");
    }

    #[test]
    fn recent_cron_ordering_clamps_future_timestamps_to_now() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());
        let store = CronStore::new(root.root());
        let now_utc = 20_000_i64;
        let job = lpm_cron::CronJob::new(
            "sync".to_string(),
            JobScope::Global,
            "@hourly".to_string(),
            None,
            lpm_cron::CronTarget::Script {
                name: "sync".into(),
                args: vec![],
            },
            now_utc,
        )
        .unwrap();
        let job_id = job.id.clone();
        store
            .update_registry(now_utc, |reg| {
                reg.jobs.push(job);
                Ok(())
            })
            .unwrap();

        let mk = |run_id: &str, started_at_utc: i64, ended_at_utc: i64| lpm_cron::RunRecord {
            run_id: run_id.to_string(),
            job_id: job_id.clone(),
            slot_utc: started_at_utc,
            started_at_utc,
            ended_at_utc,
            duration_ms: 0,
            exit_code: Some(0),
            signal: None,
            status: RunStatus::Succeeded,
            trigger: RunTrigger::Schedule,
            log_file: None,
            message: None,
            lpm_version: "0.91.0".to_string(),
        };

        // Far-future timestamp clamps to now_utc, so a current-time run with a
        // higher numeric run_id ranks ahead of it instead of being permanently buried.
        lpm_cron::append_run_record(
            &store.runs_dir(),
            &mk("20000-1", now_utc + 86_400, now_utc + 86_400),
        )
        .unwrap();
        lpm_cron::append_run_record(&store.runs_dir(), &mk("20000-2", now_utc, now_utc)).unwrap();

        let mut labels = LabelCache::default();
        let snap = load_crons_snapshot(&root, &mut labels, now_utc).unwrap();
        let ids: Vec<&str> = snap.recent_runs.iter().map(|r| r.run_id.as_str()).collect();
        assert_eq!(ids, vec!["20000-2", "20000-1"]);
    }
}
