use crate::CronError;
use crate::private_dir::ensure_private_directory;
use crate::registry::open_lock_file;
use fd_lock::RwLock;
use lpm_common::atomic_write::{AtomicWriteOptions, write_file_atomic_with_options};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Maximum history records retained per job in `runs/<id>.jsonl`.
pub const MAX_RUN_HISTORY: usize = 100;

/// Maximum log files retained per job under `logs/<id>/`.
pub const MAX_LOG_FILES_PER_JOB: usize = 20;

/// Maximum total log bytes retained per job under `logs/<id>/` (50 MiB).
pub const MAX_LOG_BYTES_PER_JOB: u64 = 50 * 1024 * 1024;

/// Maximum bytes stored per individual run log file (10 MiB).
pub const MAX_LOG_BYTES_PER_RUN: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunTrigger {
    Schedule,
    CatchUp,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Succeeded,
    Failed,
    TimedOut,
    Replaced,
    Cancelled,
    SkippedOverlap,
    SkippedProjectMissing,
    SkippedNeedsApproval,
    SecretsLocked,
    EnvUnresolvable,
    SpawnFailed,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Replaced => "replaced",
            Self::Cancelled => "cancelled",
            Self::SkippedOverlap => "skipped_overlap",
            Self::SkippedProjectMissing => "skipped_project_missing",
            Self::SkippedNeedsApproval => "skipped_needs_approval",
            Self::SecretsLocked => "secrets_locked",
            Self::EnvUnresolvable => "env_unresolvable",
            Self::SpawnFailed => "spawn_failed",
        }
    }

    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::Failed
                | Self::TimedOut
                | Self::SecretsLocked
                | Self::EnvUnresolvable
                | Self::SpawnFailed
        )
    }

    /// Returns `true` for statuses that represent an executed or attempted run
    /// rather than a skipped scheduling slot.
    pub fn is_completed(self) -> bool {
        match self {
            Self::Succeeded
            | Self::Failed
            | Self::TimedOut
            | Self::Replaced
            | Self::Cancelled
            | Self::SecretsLocked
            | Self::EnvUnresolvable
            | Self::SpawnFailed => true,
            Self::SkippedOverlap | Self::SkippedProjectMissing | Self::SkippedNeedsApproval => {
                false
            }
        }
    }
}

/// Parses `<timestamp>-<pid>` run IDs numerically for deterministic tie-breaking
/// when two runs finish in the same second, falling back to lexicographic order.
fn run_id_sort_key(run_id: &str) -> (u64, u64, &str) {
    if let Some((a, b)) = run_id.split_once('-')
        && let (Ok(ts), Ok(seq)) = (a.parse::<u64>(), b.parse::<u64>())
    {
        return (ts, seq, run_id);
    }
    (0, 0, run_id)
}

/// One execution outcome appended to `$LPM_HOME/cron/runs/<job-id>.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    pub job_id: String,
    /// Scheduled slot timestamp (UTC seconds), or `started_at_utc` for manual runs.
    pub slot_utc: i64,
    pub started_at_utc: i64,
    pub ended_at_utc: i64,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub status: RunStatus,
    pub trigger: RunTrigger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
    pub lpm_version: String,
}

impl RunRecord {
    /// Orders two records newest-first for the recent completed crons list,
    /// clamping future timestamps to `now_utc` and breaking same-second ties
    /// numerically on `<ts>-<pid>` run IDs.
    pub fn cmp_recent_desc(&self, other: &Self, now_utc: i64) -> std::cmp::Ordering {
        other
            .ended_at_utc
            .min(now_utc)
            .cmp(&self.ended_at_utc.min(now_utc))
            .then_with(|| {
                other
                    .started_at_utc
                    .min(now_utc)
                    .cmp(&self.started_at_utc.min(now_utc))
            })
            .then_with(|| run_id_sort_key(&other.run_id).cmp(&run_id_sort_key(&self.run_id)))
    }
}

/// Append a run record to `runs_dir/<job_id>.jsonl`, pruning to [`MAX_RUN_HISTORY`],
/// serialized under a per-job lock file so concurrent appends never drop records.
pub fn append_run_record(runs_dir: &Path, record: &RunRecord) -> Result<(), CronError> {
    ensure_private_directory(runs_dir)?;
    let lock_path = runs_dir.join(format!("{}.lock", record.job_id));
    let lock_file = open_lock_file(&lock_path)?;
    let mut lock = RwLock::new(lock_file);
    let _guard = lock.write()?;

    let path = runs_dir.join(format!("{}.jsonl", record.job_id));
    let mut line = serde_json::to_string(record)
        .map_err(|error| CronError::RegistryCorrupt(error.to_string()))?;
    line.push('\n');

    let mut file = open_owner_only_append(&path)?;
    file.write_all(line.as_bytes())?;
    drop(file);

    prune_history_file(&path, MAX_RUN_HISTORY)?;
    Ok(())
}

/// Read the most recent `limit` run records for `job_id` (newest last).
/// Corrupt or non-UTF-8 lines are skipped rather than failing the whole read.
pub fn read_recent_runs(
    runs_dir: &Path,
    job_id: &str,
    limit: usize,
) -> Result<Vec<RunRecord>, CronError> {
    use std::io::{Read, Seek, SeekFrom};

    const MAX_RUN_HISTORY_BYTES: u64 = 2 * 1024 * 1024;
    if job_id.is_empty()
        || job_id == "."
        || job_id == ".."
        || job_id.contains('/')
        || job_id.contains('\\')
        || job_id.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Ok(Vec::new());
    }
    let path = runs_dir.join(format!("{job_id}.jsonl"));
    let mut file = match lpm_common::open_nofollow(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(CronError::Io(error)),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CronError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "run history path is not a regular file",
        )));
    }
    let total_len = meta.len();
    let tailed = total_len > MAX_RUN_HISTORY_BYTES;
    if tailed {
        let _ = file.seek(SeekFrom::Start(total_len - MAX_RUN_HISTORY_BYTES));
    }
    let mut bytes = Vec::with_capacity(total_len.min(MAX_RUN_HISTORY_BYTES) as usize);
    (&mut file)
        .take(MAX_RUN_HISTORY_BYTES)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() && tailed {
        let _ = file.seek(SeekFrom::Start(0));
        (&mut file)
            .take(MAX_RUN_HISTORY_BYTES)
            .read_to_end(&mut bytes)?;
    }
    let slice = if tailed {
        match bytes.iter().position(|&b| b == b'\n') {
            Some(nl) if nl + 1 < bytes.len() => &bytes[nl + 1..],
            _ => &bytes[..],
        }
    } else {
        &bytes[..]
    };
    let content = String::from_utf8_lossy(slice);
    let mut records = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(record) = serde_json::from_str::<RunRecord>(trimmed) {
            records.push(record);
        }
    }
    if records.len() > limit {
        let drain_count = records.len() - limit;
        records.drain(0..drain_count);
    }
    Ok(records)
}

/// Returns whether a non-manual run for `(job_id, slot_utc)` was already
/// recorded, preventing duplicate fires if `internal-cron-tick` restarts mid-dispatch.
pub fn has_scheduled_slot_run(
    runs_dir: &Path,
    job_id: &str,
    slot_utc: i64,
) -> Result<bool, CronError> {
    let recent = read_recent_runs(runs_dir, job_id, MAX_RUN_HISTORY)?;
    Ok(recent
        .iter()
        .any(|record| record.slot_utc == slot_utc && record.trigger != RunTrigger::Manual))
}

/// Prune log files in `job_logs_dir` so at most [`MAX_LOG_FILES_PER_JOB`] files
/// and [`MAX_LOG_BYTES_PER_JOB`] total bytes remain (oldest deleted first).
pub fn prune_job_logs(job_logs_dir: &Path) -> Result<(), CronError> {
    let entries = match std::fs::read_dir(job_logs_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(CronError::Io(error)),
    };

    let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("log") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            files.push((path, meta.len(), mtime));
        }
    }

    // Oldest first so we delete from the front.
    files.sort_by_key(|(_, _, mtime)| *mtime);

    let mut total_bytes: u64 = files.iter().map(|(_, len, _)| *len).sum();
    let mut remaining = files.len();

    for (path, len, _) in files {
        if remaining <= MAX_LOG_FILES_PER_JOB && total_bytes <= MAX_LOG_BYTES_PER_JOB {
            break;
        }
        let _ = std::fs::remove_file(&path);
        remaining -= 1;
        total_bytes = total_bytes.saturating_sub(len);
    }

    Ok(())
}

fn prune_history_file(path: &Path, max_lines: usize) -> Result<(), CronError> {
    let bytes = std::fs::read(path)?;
    let content = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() <= max_lines {
        return Ok(());
    }
    let kept = &lines[lines.len() - max_lines..];
    let mut out = kept.join("\n");
    out.push('\n');
    write_file_atomic_with_options(path, out.as_bytes(), AtomicWriteOptions::new().owner_only())?;
    Ok(())
}

fn open_owner_only_append(path: &Path) -> Result<std::fs::File, CronError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(windows)]
    {
        let _ = lpm_common::owner_only::protect_file(&file);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(job_id: &str, slot: i64, trigger: RunTrigger) -> RunRecord {
        RunRecord {
            run_id: format!("run-{slot}"),
            job_id: job_id.to_string(),
            slot_utc: slot,
            started_at_utc: slot,
            ended_at_utc: slot + 1,
            duration_ms: 1000,
            exit_code: Some(0),
            signal: None,
            status: RunStatus::Succeeded,
            trigger,
            message: None,
            log_file: None,
            lpm_version: "0.90.0".to_string(),
        }
    }

    #[test]
    fn scheduled_slot_idempotency_ignores_manual_runs() {
        let dir = tempfile::tempdir().unwrap();
        append_run_record(dir.path(), &sample_record("j1", 1000, RunTrigger::Manual)).unwrap();
        assert!(!has_scheduled_slot_run(dir.path(), "j1", 1000).unwrap());

        append_run_record(dir.path(), &sample_record("j1", 1000, RunTrigger::Schedule)).unwrap();
        assert!(has_scheduled_slot_run(dir.path(), "j1", 1000).unwrap());
    }

    #[test]
    fn history_file_prunes_to_max_run_history() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..(MAX_RUN_HISTORY as i64 + 15) {
            append_run_record(
                dir.path(),
                &sample_record("j2", 1000 + i, RunTrigger::Schedule),
            )
            .unwrap();
        }
        let rows = read_recent_runs(dir.path(), "j2", MAX_RUN_HISTORY + 50).unwrap();
        assert_eq!(rows.len(), MAX_RUN_HISTORY);
        assert_eq!(rows.first().unwrap().slot_utc, 1015);
        assert_eq!(
            rows.last().unwrap().slot_utc,
            1000 + MAX_RUN_HISTORY as i64 + 14
        );
    }

    #[test]
    fn concurrent_append_and_prune_keeps_history_file_intact() {
        let dir = tempfile::tempdir().unwrap();
        // Seed near MAX_RUN_HISTORY so every concurrent thread triggers prune.
        for i in 0..MAX_RUN_HISTORY as i64 {
            append_run_record(dir.path(), &sample_record("race", i, RunTrigger::Schedule)).unwrap();
        }
        std::thread::scope(|s| {
            for t in 0..4 {
                let path = dir.path();
                s.spawn(move || {
                    for k in 0..10 {
                        let slot = 10_000 + t * 100 + k;
                        append_run_record(path, &sample_record("race", slot, RunTrigger::Schedule))
                            .unwrap();
                    }
                });
            }
        });
        let rows = read_recent_runs(dir.path(), "race", MAX_RUN_HISTORY + 50).unwrap();
        assert_eq!(rows.len(), MAX_RUN_HISTORY);
        let new_slots: usize = rows.iter().filter(|r| r.slot_utc >= 10_000).count();
        assert_eq!(new_slots, 40);
    }

    #[test]
    fn replaced_run_status_serializes_cleanly_and_is_not_a_failure() {
        assert_eq!(RunStatus::Replaced.as_str(), "replaced");
        assert!(!RunStatus::Replaced.is_failure());
        let encoded = serde_json::to_string(&RunStatus::Replaced).unwrap();
        assert_eq!(encoded, "\"replaced\"");
        let decoded: RunStatus = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, RunStatus::Replaced);
    }

    #[test]
    fn oversized_history_file_tails_recent_records_and_preserves_slot_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let big_msg = "x".repeat(32 * 1024);
        let mut content = String::new();
        for i in 0..80i64 {
            let mut rec = sample_record("big", 10_000 + i, RunTrigger::Schedule);
            rec.message = Some(big_msg.clone());
            content.push_str(&serde_json::to_string(&rec).unwrap());
            content.push('\n');
        }
        assert!(content.len() > 2 * 1024 * 1024);
        std::fs::write(dir.path().join("big.jsonl"), content).unwrap();

        assert!(has_scheduled_slot_run(dir.path(), "big", 10_079).unwrap());
        let last = read_recent_runs(dir.path(), "big", 1).unwrap();
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].slot_utc, 10_079);
    }
}
