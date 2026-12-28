use crate::hints::{WakeHints, compile_wake_hints};
use crate::history::{RunRecord, read_recent_runs};
use crate::job::{CronJob, JobScope};
use crate::registry::{CronRegistry, CronStore, ScheduleIndex};
use crate::schedule::{next_fire_after, resolve_timezone};
use crate::{CronError, CronExpr};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Computed health/lifecycle state for a registered cron job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobHealthState {
    Active,
    Paused,
    ProjectMissing,
    Failing,
    Stalled,
}

impl JobHealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::ProjectMissing => "project_missing",
            Self::Failing => "failing",
            Self::Stalled => "stalled",
        }
    }
}

/// Read-only presentation view of one cron job (shared by CLI, doctor, menu, MCP).
#[derive(Debug, Clone)]
pub struct JobView {
    pub job: CronJob,
    pub in_current_project: bool,
    pub schedule_description: String,
    pub next_fire_rfc3339: Option<String>,
    pub next_fire_utc: Option<i64>,
    pub last_run: Option<RunRecord>,
    pub state: JobHealthState,
}

/// Machine-wide read-only snapshot of all registered cron jobs.
#[derive(Debug, Clone)]
pub struct CronSnapshot {
    pub jobs: Vec<JobView>,
    pub hints: WakeHints,
    pub index: Option<ScheduleIndex>,
    pub dispatcher_stalled: bool,
}

/// Build a machine-wide snapshot ordered with current-project jobs first,
/// followed by other projects and global jobs.
pub fn build_snapshot(
    store: &CronStore,
    current_project: Option<&Path>,
    now_utc: i64,
    local_tz: &TimeZone,
) -> Result<CronSnapshot, CronError> {
    let registry = store.load_registry()?;
    build_snapshot_from_registry(store, &registry, current_project, now_utc, local_tz)
}

/// Build a machine-wide snapshot alongside up to `recent_per_job` most recent
/// completed runs per job, sharing one history file read per job so job health
/// and recent-run history stay consistent without reading each JSONL file twice.
pub fn build_snapshot_with_recent_runs(
    store: &CronStore,
    current_project: Option<&Path>,
    now_utc: i64,
    local_tz: &TimeZone,
    recent_per_job: usize,
) -> Result<(CronSnapshot, Vec<RunRecord>), CronError> {
    let registry = store.load_registry()?;
    Ok(build_snapshot_from_registry_with_recent(
        store,
        &registry,
        current_project,
        now_utc,
        local_tz,
        recent_per_job,
    ))
}

pub fn build_snapshot_from_registry(
    store: &CronStore,
    registry: &CronRegistry,
    current_project: Option<&Path>,
    now_utc: i64,
    local_tz: &TimeZone,
) -> Result<CronSnapshot, CronError> {
    let (snapshot, _) = build_snapshot_from_registry_with_recent(
        store,
        registry,
        current_project,
        now_utc,
        local_tz,
        0,
    );
    Ok(snapshot)
}

fn build_snapshot_from_registry_with_recent(
    store: &CronStore,
    registry: &CronRegistry,
    current_project: Option<&Path>,
    now_utc: i64,
    local_tz: &TimeZone,
    recent_per_job: usize,
) -> (CronSnapshot, Vec<RunRecord>) {
    let index = store.read_index();
    let hints = compile_wake_hints(&registry.jobs, local_tz);
    let dispatcher_stalled = is_dispatcher_stalled(index, &hints, now_utc);
    let now_ts = Timestamp::from_second(now_utc).unwrap_or(Timestamp::UNIX_EPOCH);

    let mut views = Vec::with_capacity(registry.jobs.len());
    let mut recent_runs = Vec::new();
    let runs_dir = store.runs_dir();
    let read_limit = if recent_per_job == 0 {
        1
    } else {
        crate::MAX_RUN_HISTORY
    };
    for job in &registry.jobs {
        let in_current_project = match (&job.scope, current_project) {
            (JobScope::Project { root, .. }, Some(cur)) => root.as_path() == cur,
            _ => false,
        };
        let schedule_description =
            CronExpr::parse(&job.schedule).map_or_else(|_| job.schedule.clone(), |e| e.describe());

        let (next_fire_rfc3339, next_fire_utc) = if job.enabled {
            match (
                CronExpr::parse(&job.schedule),
                resolve_timezone(job.tz.as_deref()),
            ) {
                (Ok(expr), Ok(tz)) => next_fire_after(&expr, now_ts, &tz)
                    .map_or((None, None), |z| {
                        (Some(z.to_string()), Some(z.timestamp().as_second()))
                    }),
                _ => (None, None),
            }
        } else {
            (None, None)
        };

        let history = read_recent_runs(&runs_dir, &job.id, read_limit).unwrap_or_default();
        let last_run = history.last().cloned();
        if recent_per_job > 0 {
            let mut job_recent: Vec<RunRecord> = history
                .into_iter()
                .filter(|run| run.status.is_completed() && run.job_id == job.id)
                .collect();
            job_recent.sort_by(|a, b| a.cmp_recent_desc(b, now_utc));
            job_recent.truncate(recent_per_job);
            recent_runs.extend(job_recent);
        }

        let project_missing = match &job.scope {
            JobScope::Global => false,
            JobScope::Project { root, identity, .. } => {
                !root.is_dir() || identity.as_ref().is_some_and(|ident| !ident.matches(root))
            }
        };

        let state = if !job.enabled {
            JobHealthState::Paused
        } else if project_missing {
            JobHealthState::ProjectMissing
        } else if dispatcher_stalled {
            JobHealthState::Stalled
        } else if last_run.as_ref().is_some_and(|run| run.status.is_failure()) {
            JobHealthState::Failing
        } else {
            JobHealthState::Active
        };

        views.push(JobView {
            job: job.clone(),
            in_current_project,
            schedule_description,
            next_fire_rfc3339,
            next_fire_utc,
            last_run,
            state,
        });
    }

    // Group current project first, then other projects alphabetically, then global.
    views.sort_by(|a, b| {
        let rank = |v: &JobView| -> u8 {
            if v.in_current_project {
                0
            } else if !v.job.scope.is_global() {
                1
            } else {
                2
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| {
                a.job
                    .scope
                    .display_label()
                    .cmp(&b.job.scope.display_label())
            })
            .then_with(|| a.job.name.cmp(&b.job.name))
    });

    (
        CronSnapshot {
            jobs: views,
            hints,
            index,
            dispatcher_stalled,
        },
        recent_runs,
    )
}

/// Detect a stalled OS dispatcher when enabled jobs exist and more than two
/// expected wake intervals (minimum 3 minutes) have elapsed since `last_tick_utc`.
pub fn is_dispatcher_stalled(
    index: Option<ScheduleIndex>,
    hints: &WakeHints,
    now_utc: i64,
) -> bool {
    let Some(max_gap) = hints.max_expected_gap_secs() else {
        return false;
    };
    let Some(idx) = index else {
        return false;
    };
    if idx.enabled_count == 0 || idx.last_tick_utc <= 0 {
        return false;
    }
    let threshold = (max_gap.saturating_mul(2)).max(180);
    now_utc.saturating_sub(idx.last_tick_utc) > threshold
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::CronTarget;
    use std::path::PathBuf;

    #[test]
    fn snapshot_groups_current_project_jobs_before_other_projects_and_global() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let proj_a = dir.path().join("proj-a");
        let proj_b = dir.path().join("proj-b");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();

        let now = 1_781_517_600;
        let global_job = CronJob::new(
            "gc".to_string(),
            JobScope::Global,
            "@weekly".to_string(),
            None,
            CronTarget::Lpm {
                args: vec!["cache".into(), "prune".into()],
            },
            now,
        )
        .unwrap();
        let other_job = CronJob::new(
            "alpha".to_string(),
            JobScope::Project {
                root: proj_a,
                identity: None,
                filter: None,
            },
            "@daily".to_string(),
            None,
            CronTarget::Script {
                name: "build".into(),
                args: vec![],
            },
            now,
        )
        .unwrap();
        let current_job = CronJob::new(
            "zebra".to_string(),
            JobScope::Project {
                root: proj_b.clone(),
                identity: None,
                filter: None,
            },
            "@hourly".to_string(),
            None,
            CronTarget::Script {
                name: "sync".into(),
                args: vec![],
            },
            now,
        )
        .unwrap();

        store
            .update_registry(now, |reg| {
                reg.jobs = vec![global_job, other_job, current_job];
                Ok(())
            })
            .unwrap();

        let snap = build_snapshot(&store, Some(&proj_b), now, &TimeZone::UTC).unwrap();
        let names: Vec<&str> = snap.jobs.iter().map(|v| v.job.name.as_str()).collect();
        assert_eq!(names, vec!["zebra", "alpha", "gc"]);
        assert!(snap.jobs[0].in_current_project);
        assert!(!snap.jobs[1].in_current_project);
        assert!(!snap.jobs[2].in_current_project);
    }

    #[test]
    fn stall_detector_flags_dispatcher_after_two_missed_hint_intervals() {
        let hints = WakeHints::EveryMinute;
        let fresh = ScheduleIndex {
            earliest_next_due_utc: 2000,
            last_tick_utc: 1900,
            registry_gen: 1,
            enabled_count: 1,
            local_tz_hash: crate::registry::current_local_tz_hash(),
        };
        assert!(!is_dispatcher_stalled(Some(fresh), &hints, 2000));
        assert!(is_dispatcher_stalled(Some(fresh), &hints, 2200));

        // Missing project directory reports ProjectMissing.
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let missing_job = CronJob::new(
            "ghost".to_string(),
            JobScope::Project {
                root: PathBuf::from("/nonexistent/lpm-cron-missing-dir"),
                identity: None,
                filter: None,
            },
            "@daily".to_string(),
            None,
            CronTarget::Script {
                name: "x".into(),
                args: vec![],
            },
            1000,
        )
        .unwrap();
        store
            .update_registry(1000, |reg| {
                reg.jobs.push(missing_job);
                Ok(())
            })
            .unwrap();
        let snap = build_snapshot(&store, None, 1000, &TimeZone::UTC).unwrap();
        assert_eq!(snap.jobs[0].state, JobHealthState::ProjectMissing);
    }

    #[test]
    fn per_job_recent_cutoff_applies_global_timestamp_and_numeric_pid_ordering() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let now = 20_000_i64;
        let job = CronJob::new(
            "sync".to_string(),
            JobScope::Global,
            "@hourly".to_string(),
            None,
            CronTarget::Script {
                name: "sync".into(),
                args: vec![],
            },
            now,
        )
        .unwrap();
        let job_id = job.id.clone();
        store
            .update_registry(now, |reg| {
                reg.jobs.push(job);
                Ok(())
            })
            .unwrap();

        let mk = |run_id: &str, ended_at: i64, record_job_id: &str| RunRecord {
            run_id: run_id.to_string(),
            job_id: record_job_id.to_string(),
            slot_utc: ended_at - 5,
            started_at_utc: ended_at - 5,
            ended_at_utc: ended_at,
            duration_ms: 5_000,
            exit_code: Some(0),
            signal: None,
            status: crate::RunStatus::Succeeded,
            trigger: crate::RunTrigger::Schedule,
            log_file: None,
            message: None,
            lpm_version: "0.91.0".to_string(),
        };

        // Append two tied older records in reverse rank order (10608-1000 before 10608-999),
        // followed by 9 newer records, plus a foreign-job_id record written directly into
        // `<job_id>.jsonl` that must be ignored by the per-job filter.
        crate::append_run_record(&store.runs_dir(), &mk("10608-1000", 10_608, &job_id)).unwrap();
        crate::append_run_record(&store.runs_dir(), &mk("10608-999", 10_608, &job_id)).unwrap();
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(store.runs_dir().join(format!("{job_id}.jsonl")))
                .unwrap();
            writeln!(
                file,
                "{}",
                serde_json::to_string(&mk("19999-1", 19_999, "wrong-job")).unwrap()
            )
            .unwrap();
        }
        for idx in 1..=9_i64 {
            crate::append_run_record(
                &store.runs_dir(),
                &mk(&format!("{}-1", 11_000 + idx), 11_000 + idx, &job_id),
            )
            .unwrap();
        }

        let (_, recent) =
            build_snapshot_with_recent_runs(&store, None, now, &TimeZone::UTC, 10).unwrap();
        let ids: Vec<&str> = recent.iter().map(|r| r.run_id.as_str()).collect();
        assert_eq!(ids.len(), 10);
        assert!(ids.contains(&"10608-1000"));
        assert!(!ids.contains(&"10608-999"));
        assert!(!ids.contains(&"19999-1"));
        assert_eq!(ids[9], "10608-1000");
    }
}
