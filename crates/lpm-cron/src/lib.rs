//! Pure cron scheduling engine, timezone evaluator, wake-hint compiler,
//! registry, and run history store for `lpm cron`.

pub mod error;
pub mod expr;
pub mod hints;
pub mod history;
pub mod job;
pub mod model;
pub mod private_dir;
pub mod registry;
pub mod schedule;

pub use error::CronError;
pub use expr::CronExpr;
pub use hints::{MAX_WAKE_TRIGGERS, WakeHints, compile_wake_hints};
pub use history::{
    MAX_LOG_BYTES_PER_JOB, MAX_LOG_BYTES_PER_RUN, MAX_LOG_FILES_PER_JOB, MAX_RUN_HISTORY,
    RunRecord, RunStatus, RunTrigger, append_run_record, has_scheduled_slot_run, prune_job_logs,
    read_recent_runs,
};
pub use job::{
    CatchUpPolicy, CronJob, CronTarget, DEFAULT_TIMEOUT_SECS, JobScope, JobSource, LogPolicy,
    MAX_CATCH_UP_WINDOW_SECS, MAX_JOB_NAME_LEN, OverlapPolicy, ProjectIdentity, derive_job_id,
    validate_job_name,
};
pub use model::{
    CronSnapshot, JobHealthState, JobView, build_snapshot, build_snapshot_from_registry,
    build_snapshot_with_recent_runs, is_dispatcher_stalled,
};
pub use private_dir::{ensure_private_directory, verify_safe_project_dir};
pub use registry::{
    CronRegistry, CronStore, DueJob, REGISTRY_SCHEMA_VERSION, ScheduleIndex, TickDecision,
    compute_schedule_index, current_local_tz_hash, has_duplicate_in_scope, open_lock_file,
    resolve_job,
};
pub use schedule::{
    MAX_FIRES_IN_WINDOW, fires_in, latest_fire_in, next_fire_after, next_n_fires, resolve_timezone,
};
