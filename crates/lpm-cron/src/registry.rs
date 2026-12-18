use crate::history::{RunTrigger, has_scheduled_slot_run};
use crate::job::{CatchUpPolicy, CronJob, JobScope, MAX_CATCH_UP_WINDOW_SECS};
use crate::private_dir::ensure_private_directory;
use crate::schedule::{latest_fire_in, next_fire_after, resolve_timezone};
use crate::{CronError, CronExpr};
use fd_lock::RwLock;
use jiff::Timestamp;
use jiff::tz::TimeZone;
use lpm_common::atomic_write::{AtomicWriteOptions, write_file_atomic_with_options};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

const MAX_REGISTRY_BYTES: u64 = 8 * 1024 * 1024;

/// Current `jobs.json` schema version.
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

const INDEX_MAGIC: &[u8; 8] = b"LPMCRON\x02";
const INDEX_LEN: usize = 48;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronRegistry {
    pub schema_version: u32,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub jobs: Vec<CronJob>,
}

impl Default for CronRegistry {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            generation: 0,
            jobs: Vec::new(),
        }
    }
}

/// Fixed 48-byte binary fast-path header stored at `$LPM_HOME/cron/schedule.idx`.
///
/// Read synchronously by `internal-cron-tick` before starting Tokio or parsing
/// `jobs.json`, allowing idle wakes to exit in ~1–2 ms. Written ONLY while
/// holding `registry.lock`; `try_fast_noop_tick` updates `tick.heartbeat`
/// separately so it can never clobber a concurrent `update_registry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleIndex {
    /// Earliest upcoming fire instant across all enabled jobs (`i64::MAX` when none).
    pub earliest_next_due_utc: i64,
    /// UTC timestamp of the last `internal-cron-tick` heartbeat (`0` if never ticked).
    pub last_tick_utc: i64,
    /// Monotonic registry generation matching `CronRegistry::generation`.
    pub registry_gen: u64,
    /// Number of enabled jobs when this index was computed.
    pub enabled_count: u64,
    /// Stable hash of the system timezone when this index was computed.
    pub local_tz_hash: u64,
}

impl ScheduleIndex {
    pub fn empty() -> Self {
        Self {
            earliest_next_due_utc: i64::MAX,
            last_tick_utc: 0,
            registry_gen: 0,
            enabled_count: 0,
            local_tz_hash: current_local_tz_hash(),
        }
    }

    pub fn to_bytes(self) -> [u8; INDEX_LEN] {
        let mut buf = [0u8; INDEX_LEN];
        buf[0..8].copy_from_slice(INDEX_MAGIC);
        buf[8..16].copy_from_slice(&self.earliest_next_due_utc.to_le_bytes());
        buf[16..24].copy_from_slice(&self.last_tick_utc.to_le_bytes());
        buf[24..32].copy_from_slice(&self.registry_gen.to_le_bytes());
        buf[32..40].copy_from_slice(&self.enabled_count.to_le_bytes());
        buf[40..48].copy_from_slice(&self.local_tz_hash.to_le_bytes());
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != INDEX_LEN || &bytes[0..8] != INDEX_MAGIC {
            return None;
        }
        Some(Self {
            earliest_next_due_utc: i64::from_le_bytes(bytes[8..16].try_into().ok()?),
            last_tick_utc: i64::from_le_bytes(bytes[16..24].try_into().ok()?),
            registry_gen: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
            enabled_count: u64::from_le_bytes(bytes[32..40].try_into().ok()?),
            local_tz_hash: u64::from_le_bytes(bytes[40..48].try_into().ok()?),
        })
    }
}

/// Stable 64-bit fingerprint of the machine's current local timezone.
pub fn current_local_tz_hash() -> u64 {
    let tz = TimeZone::system();
    let mut hasher = Sha256::new();
    if let Some(iana) = tz.iana_name() {
        hasher.update(b"iana:");
        hasher.update(iana.as_bytes());
    } else {
        hasher.update(b"offset:");
        let offset = tz.to_offset(Timestamp::now()).seconds();
        hasher.update(offset.to_le_bytes());
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[0..8].try_into().unwrap())
}

/// One due job selected by [`CronStore::plan_tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueJob {
    pub job_id: String,
    pub slot_utc: i64,
    pub trigger: RunTrigger,
}

/// Outcome of a tick evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickDecision {
    pub due: Vec<DueJob>,
    pub next_due_utc: i64,
    pub clock_moved_backwards: bool,
    pub tz_changed: bool,
}

/// Authoritative per-`LPM_HOME` storage rooted at `<lpm_home>/cron`.
#[derive(Debug, Clone)]
pub struct CronStore {
    root: PathBuf,
}

impl CronStore {
    pub fn new(lpm_home: &Path) -> Self {
        Self {
            root: lpm_home.join("cron"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn jobs_path(&self) -> PathBuf {
        self.root.join("jobs.json")
    }

    pub fn index_path(&self) -> PathBuf {
        self.root.join("schedule.idx")
    }

    pub fn heartbeat_path(&self) -> PathBuf {
        self.root.join("tick.heartbeat")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    pub fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn job_logs_dir(&self, job_id: &str) -> PathBuf {
        self.logs_dir().join(job_id)
    }

    pub fn job_lock_path(&self, job_id: &str) -> PathBuf {
        self.locks_dir().join(format!("{job_id}.lock"))
    }

    pub fn registry_lock_path(&self) -> PathBuf {
        self.locks_dir().join("registry.lock")
    }

    pub fn ops_lock_path(&self) -> PathBuf {
        self.locks_dir().join("ops.lock")
    }

    /// Run `f` while holding an exclusive CLI operations lock (`locks/ops.lock`)
    /// so concurrent `add`/`update`/`pause`/`remove`/`repair` invocations cannot
    /// interleave registry edits and OS dispatcher syncs.
    pub fn with_ops_lock<T>(
        &self,
        f: impl FnOnce() -> Result<T, CronError>,
    ) -> Result<T, CronError> {
        self.ensure_layout()?;
        let lock_file = open_lock_file(&self.ops_lock_path())?;
        let mut lock = RwLock::new(lock_file);
        let _guard = lock.write()?;
        f()
    }

    /// Ensure the private cron directory layout exists (`0700` on Unix).
    pub fn ensure_layout(&self) -> Result<(), CronError> {
        ensure_private_directory(&self.root)?;
        ensure_private_directory(&self.locks_dir())?;
        ensure_private_directory(&self.runs_dir())?;
        ensure_private_directory(&self.logs_dir())?;
        Ok(())
    }

    /// Read the separate 8-byte tick heartbeat if present and valid.
    pub fn read_heartbeat(&self) -> Option<i64> {
        let (bytes, _) = lpm_common::read_file_capped_unlinked(&self.heartbeat_path(), 64).ok()?;
        let arr: [u8; 8] = bytes.try_into().ok()?;
        Some(i64::from_le_bytes(arr))
    }

    /// Write the 8-byte tick heartbeat atomically (owner-only).
    pub fn write_heartbeat(&self, now_utc: i64) -> Result<(), CronError> {
        ensure_private_directory(&self.root)?;
        write_file_atomic_with_options(
            &self.heartbeat_path(),
            now_utc.to_le_bytes(),
            AtomicWriteOptions::new().owner_only(),
        )?;
        Ok(())
    }

    fn read_raw_index(&self) -> Option<ScheduleIndex> {
        let (bytes, _) = lpm_common::read_file_capped_unlinked(&self.index_path(), 128).ok()?;
        ScheduleIndex::from_bytes(&bytes)
    }

    /// Read the 48-byte fast-path index if present and valid, merged with the
    /// latest `tick.heartbeat` timestamp.
    pub fn read_index(&self) -> Option<ScheduleIndex> {
        let mut idx = self.read_raw_index()?;
        if let Some(hb) = self.read_heartbeat() {
            idx.last_tick_utc = idx.last_tick_utc.max(hb);
        }
        Some(idx)
    }

    /// Write the 48-byte fast-path index atomically (owner-only).
    pub fn write_index(&self, index: ScheduleIndex) -> Result<(), CronError> {
        ensure_private_directory(&self.root)?;
        write_file_atomic_with_options(
            &self.index_path(),
            index.to_bytes(),
            AtomicWriteOptions::new().owner_only(),
        )?;
        Ok(())
    }

    /// Fast-path check for `internal-cron-tick`: if `schedule.idx` exists,
    /// matches the current local timezone, clock did not move backwards, and
    /// `now_utc < earliest_next_due_utc`, record the heartbeat in `tick.heartbeat`
    /// without rewriting `schedule.idx` or parsing `jobs.json`.
    pub fn try_fast_noop_tick(&self, now_utc: i64) -> bool {
        let Some(idx) = self.read_raw_index() else {
            return false;
        };
        if idx.local_tz_hash != current_local_tz_hash() {
            return false;
        }
        let last_tick = self.read_heartbeat().unwrap_or(idx.last_tick_utc);
        if last_tick > now_utc {
            return false;
        }
        if now_utc < idx.earliest_next_due_utc {
            let _ = self.write_heartbeat(now_utc);
            return true;
        }
        false
    }

    /// Load the registry (returns empty default if `jobs.json` does not exist yet).
    pub fn load_registry(&self) -> Result<CronRegistry, CronError> {
        let path = self.jobs_path();
        let bytes = match lpm_common::read_file_capped_unlinked(&path, MAX_REGISTRY_BYTES) {
            Ok((bytes, _)) => bytes,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok(CronRegistry::default());
            }
            Err(lpm_common::BoundedReadError::Io { source, .. }) => {
                return Err(CronError::Io(source));
            }
            Err(error) => return Err(CronError::RegistryCorrupt(error.to_string())),
        };
        let registry: CronRegistry = serde_json::from_slice(&bytes)
            .map_err(|error| CronError::RegistryCorrupt(error.to_string()))?;
        if registry.schema_version != REGISTRY_SCHEMA_VERSION {
            return Err(CronError::RegistryCorrupt(format!(
                "unsupported schema_version {}",
                registry.schema_version
            )));
        }
        Ok(registry)
    }

    /// Atomically mutate the registry under an exclusive file lock and refresh
    /// `schedule.idx`.
    pub fn update_registry<T>(
        &self,
        now_utc: i64,
        mutate: impl FnOnce(&mut CronRegistry) -> Result<T, CronError>,
    ) -> Result<(T, CronRegistry), CronError> {
        self.ensure_layout()?;
        let lock_file = open_lock_file(&self.registry_lock_path())?;
        let mut lock = RwLock::new(lock_file);
        let _guard = lock.write()?;

        let mut registry = self.load_registry()?;
        let outcome = mutate(&mut registry)?;
        registry.generation = registry.generation.saturating_add(1);

        // Read heartbeat before invalidating schedule.idx so pending catch-up
        // slots for unchanged jobs remain due after this mutation.
        let prev_last_tick = self
            .read_heartbeat()
            .or_else(|| self.read_raw_index().map(|idx| idx.last_tick_utc))
            .unwrap_or(now_utc);

        let payload = serde_json::to_vec_pretty(&registry)
            .map_err(|error| CronError::RegistryCorrupt(error.to_string()))?;
        if payload.len() as u64 > MAX_REGISTRY_BYTES {
            return Err(CronError::RegistryCorrupt(format!(
                "cron registry exceeds maximum size of {MAX_REGISTRY_BYTES} bytes"
            )));
        }

        // Invalidate the fast-path index before writing jobs.json so a crash
        // between the two writes forces the next tick through `plan_tick`.
        let _ = std::fs::remove_file(self.index_path());

        write_file_atomic_with_options(
            &self.jobs_path(),
            payload,
            AtomicWriteOptions::new()
                .owner_only()
                .sync_file()
                .sync_parent(),
        )?;

        let index = compute_schedule_index_with_catch_up(
            &registry,
            &self.runs_dir(),
            now_utc,
            prev_last_tick,
        );
        self.write_index(index)?;

        Ok((outcome, registry))
    }

    /// Evaluate which enabled jobs are due at `now_utc`, record the tick
    /// heartbeat, and refresh `schedule.idx`.
    pub fn plan_tick(&self, now_utc: i64) -> Result<TickDecision, CronError> {
        self.ensure_layout()?;
        let lock_file = open_lock_file(&self.registry_lock_path())?;
        let mut lock = RwLock::new(lock_file);
        let _guard = lock.write()?;

        let registry = self.load_registry()?;
        let prev_index = self.read_raw_index();
        let tz_hash = current_local_tz_hash();
        let tz_changed = prev_index.is_some_and(|i| i.local_tz_hash != tz_hash);
        let prev_last_tick = self
            .read_heartbeat()
            .or_else(|| prev_index.map(|i| i.last_tick_utc))
            .unwrap_or(0);

        if prev_last_tick > now_utc {
            let next = compute_schedule_index(&registry, now_utc, now_utc);
            self.write_index(next)?;
            self.write_heartbeat(now_utc)?;
            return Ok(TickDecision {
                due: Vec::new(),
                next_due_utc: next.earliest_next_due_utc,
                clock_moved_backwards: true,
                tz_changed,
            });
        }

        let now_ts = Timestamp::from_second(now_utc).map_err(|error| {
            CronError::RegistryCorrupt(format!("invalid current timestamp {now_utc}: {error}"))
        })?;

        let mut due = Vec::new();
        for job in registry.jobs.iter().filter(|job| job.enabled) {
            let Ok(expr) = CronExpr::parse(&job.schedule) else {
                continue;
            };
            let Ok(tz) = resolve_timezone(job.tz.as_deref()) else {
                continue;
            };

            let window_start = prev_last_tick.max(job.effective_start_utc());
            let Ok(start_ts) = Timestamp::from_second(window_start) else {
                continue;
            };

            let lookback = match job.catch_up {
                CatchUpPolicy::Once => MAX_CATCH_UP_WINDOW_SECS,
                // For CatchUpPolicy::None, allow up to 90s of OS timer jitter
                // so normal systemd AccuracySec / launchd coalescing still fires
                // the current minute's slot without replaying old sleep slots.
                CatchUpPolicy::None => 90,
            };

            let Some(slot_zoned) = latest_fire_in(&expr, start_ts, now_ts, lookback, &tz) else {
                continue;
            };
            let slot_utc = slot_zoned.timestamp().as_second();

            if has_scheduled_slot_run(&self.runs_dir(), &job.id, slot_utc).unwrap_or(false) {
                continue;
            }

            let lag = now_utc.saturating_sub(slot_utc);
            let trigger = if lag > 90 {
                RunTrigger::CatchUp
            } else {
                RunTrigger::Schedule
            };
            due.push(DueJob {
                job_id: job.id.clone(),
                slot_utc,
                trigger,
            });
        }

        let next = compute_schedule_index(&registry, now_utc, now_utc);
        self.write_index(next)?;
        self.write_heartbeat(now_utc)?;

        Ok(TickDecision {
            due,
            next_due_utc: next.earliest_next_due_utc,
            clock_moved_backwards: false,
            tz_changed,
        })
    }
}

/// Resolve a job selector (job ID or name) against `registry`.
///
/// Resolution order:
/// 1. Exact `id` match.
/// 2. If `scope_filter` is given (`Some(Some(project_root))` for project-only,
///    `Some(None)` for global-only), match `name` inside that scope.
/// 3. Otherwise, prefer `current_project` match if unique; else fall back to
///    unique global or cross-project match (returning `NameAmbiguous` if multiple).
pub fn resolve_job<'a>(
    registry: &'a CronRegistry,
    selector: &str,
    scope_filter: Option<Option<&Path>>,
    current_project: Option<&Path>,
) -> Result<&'a CronJob, CronError> {
    if let Some(job) = registry.jobs.iter().find(|job| job.id == selector) {
        return Ok(job);
    }

    let scoped: Vec<&CronJob> = match scope_filter {
        Some(None) => registry
            .jobs
            .iter()
            .filter(|job| job.name == selector && job.scope.is_global())
            .collect(),
        Some(Some(root)) => registry
            .jobs
            .iter()
            .filter(|job| job.name == selector && job.scope.project_root() == Some(root))
            .collect(),
        None => {
            if let Some(current) = current_project {
                let in_project: Vec<&CronJob> = registry
                    .jobs
                    .iter()
                    .filter(|job| job.name == selector && job.scope.project_root() == Some(current))
                    .collect();
                if in_project.len() == 1 {
                    return Ok(in_project[0]);
                }
                if in_project.len() > 1 {
                    return Err(ambiguous_error(selector, &in_project));
                }
            }
            registry
                .jobs
                .iter()
                .filter(|job| job.name == selector)
                .collect()
        }
    };

    match scoped.len() {
        0 => Err(CronError::JobNotFound {
            name: selector.to_string(),
        }),
        1 => Ok(scoped[0]),
        _ => Err(ambiguous_error(selector, &scoped)),
    }
}

/// Returns whether a job with the same `(scope, name)` already exists.
pub fn has_duplicate_in_scope(registry: &CronRegistry, scope: &JobScope, name: &str) -> bool {
    registry.jobs.iter().any(|job| {
        job.name == name
            && match (&job.scope, scope) {
                (JobScope::Global, JobScope::Global) => true,
                (
                    JobScope::Project {
                        root: r1,
                        filter: f1,
                        ..
                    },
                    JobScope::Project {
                        root: r2,
                        filter: f2,
                        ..
                    },
                ) => r1 == r2 && f1 == f2,
                _ => false,
            }
    })
}

fn ambiguous_error(selector: &str, matches: &[&CronJob]) -> CronError {
    let summary = matches
        .iter()
        .map(|job| format!("{} [{}]", job.id, job.scope.display_label()))
        .collect::<Vec<_>>()
        .join(", ");
    CronError::NameAmbiguous {
        name: selector.to_string(),
        matches: summary,
    }
}

pub fn compute_schedule_index(
    registry: &CronRegistry,
    now_utc: i64,
    last_tick_utc: i64,
) -> ScheduleIndex {
    let now_ts = Timestamp::from_second(now_utc).unwrap_or(Timestamp::UNIX_EPOCH);
    let mut earliest = i64::MAX;
    let mut enabled_count = 0u64;

    for job in registry.jobs.iter().filter(|job| job.enabled) {
        enabled_count += 1;
        if let (Ok(expr), Ok(tz)) = (
            CronExpr::parse(&job.schedule),
            resolve_timezone(job.tz.as_deref()),
        ) && let Some(next) = next_fire_after(&expr, now_ts, &tz)
        {
            earliest = earliest.min(next.timestamp().as_second());
        }
    }

    ScheduleIndex {
        earliest_next_due_utc: earliest,
        last_tick_utc,
        registry_gen: registry.generation,
        enabled_count,
        local_tz_hash: current_local_tz_hash(),
    }
}

fn compute_schedule_index_with_catch_up(
    registry: &CronRegistry,
    runs_dir: &Path,
    now_utc: i64,
    prev_last_tick: i64,
) -> ScheduleIndex {
    let mut index = compute_schedule_index(registry, now_utc, prev_last_tick);
    if prev_last_tick <= 0 || prev_last_tick >= now_utc {
        return index;
    }
    let Ok(now_ts) = Timestamp::from_second(now_utc) else {
        return index;
    };

    for job in registry.jobs.iter().filter(|job| job.enabled) {
        let Ok(expr) = CronExpr::parse(&job.schedule) else {
            continue;
        };
        let Ok(tz) = resolve_timezone(job.tz.as_deref()) else {
            continue;
        };
        let window_start = prev_last_tick.max(job.effective_start_utc());
        let Ok(start_ts) = Timestamp::from_second(window_start) else {
            continue;
        };
        let lookback = match job.catch_up {
            CatchUpPolicy::Once => MAX_CATCH_UP_WINDOW_SECS,
            CatchUpPolicy::None => 90,
        };
        if let Some(slot_zoned) = latest_fire_in(&expr, start_ts, now_ts, lookback, &tz) {
            let slot_utc = slot_zoned.timestamp().as_second();
            if !has_scheduled_slot_run(runs_dir, &job.id, slot_utc).unwrap_or(false) {
                index.earliest_next_due_utc = index.earliest_next_due_utc.min(slot_utc);
            }
        }
    }

    index
}

pub fn open_lock_file(path: &Path) -> Result<File, CronError> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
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
    use crate::history::{RunRecord, RunStatus, append_run_record};
    use crate::job::CronTarget;

    fn add_job(store: &CronStore, name: &str, schedule: &str, created_at: i64) -> CronJob {
        let job = CronJob::new(
            name.to_string(),
            JobScope::Global,
            schedule.to_string(),
            Some("UTC".to_string()),
            CronTarget::Lpm {
                args: vec!["audit".to_string()],
            },
            created_at,
        )
        .unwrap();
        let returned = job.clone();
        store
            .update_registry(created_at, |reg| {
                reg.jobs.push(job);
                Ok(())
            })
            .unwrap();
        returned
    }

    #[test]
    fn fast_noop_tick_skips_before_earliest_due_and_updates_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        // 2026-06-15T10:00:00Z = 1781517600
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        add_job(&store, "hourly", "0 * * * *", base);

        // At 10:30, earliest_next_due is 11:00 -> fast no-op succeeds.
        assert!(store.try_fast_noop_tick(base + 1800));
        assert_eq!(store.read_index().unwrap().last_tick_utc, base + 1800);

        // At 11:00, earliest_next_due is reached -> fast no-op returns false.
        assert!(!store.try_fast_noop_tick(base + 3600));
    }

    #[test]
    fn plan_tick_detects_due_job_catch_up_and_prevents_double_fire() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        let job = add_job(&store, "hourly", "0 * * * *", base);

        // Simulate laptop waking up at 13:15 (missed 11:00, 12:00, 13:00).
        // CatchUpPolicy::Once collapses them into the latest slot (13:00).
        let wake = base + 3 * 3600 + 900;
        let decision = store.plan_tick(wake).unwrap();
        assert_eq!(decision.due.len(), 1);
        assert_eq!(decision.due[0].job_id, job.id);
        assert_eq!(decision.due[0].slot_utc, base + 3 * 3600);
        assert_eq!(decision.due[0].trigger, RunTrigger::CatchUp);

        // Record the run; another tick at 13:16 must NOT double-fire.
        append_run_record(
            &store.runs_dir(),
            &RunRecord {
                run_id: "r1".to_string(),
                job_id: job.id,
                slot_utc: decision.due[0].slot_utc,
                started_at_utc: wake,
                ended_at_utc: wake + 1,
                duration_ms: 1000,
                exit_code: Some(0),
                signal: None,
                status: RunStatus::Succeeded,
                trigger: RunTrigger::CatchUp,
                message: None,
                log_file: None,
                lpm_version: "0.90.0".to_string(),
            },
        )
        .unwrap();

        let second = store.plan_tick(wake + 60).unwrap();
        assert!(second.due.is_empty());
    }

    #[test]
    fn clock_moving_backwards_resets_heartbeat_and_runs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        add_job(&store, "minutely", "* * * * *", base);

        let decision = store.plan_tick(base - 120).unwrap();
        assert!(decision.clock_moved_backwards);
        assert!(decision.due.is_empty());
        assert_eq!(store.read_index().unwrap().last_tick_utc, base - 120);
    }

    #[test]
    fn update_registry_preserves_pending_catch_up_slot_for_unchanged_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        let job = add_job(&store, "hourly", "0 * * * *", base);
        assert!(store.try_fast_noop_tick(base + 60));

        // Dispatcher was down until 11:30 (missed the 11:00 slot). Now another
        // registry mutation happens (e.g. `lpm cron repair` or adding a weekly job).
        let later = base + 5400; // 11:30
        add_job(&store, "weekly", "0 0 * * 0", later);

        // Fast noop tick must NOT skip the pending 11:00 catch-up slot!
        assert!(!store.try_fast_noop_tick(later));
        let decision = store.plan_tick(later).unwrap();
        assert_eq!(decision.due.len(), 1);
        assert_eq!(decision.due[0].job_id, job.id);
        assert_eq!(decision.due[0].slot_utc, base + 3600);
        assert_eq!(decision.due[0].trigger, RunTrigger::CatchUp);
    }

    #[test]
    fn corrupt_history_file_for_one_job_does_not_abort_tick_for_other_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        let bad = add_job(&store, "bad", "0 * * * *", base);
        let good = add_job(&store, "good", "0 * * * *", base);

        // Corrupt `bad`'s history file with invalid UTF-8 bytes.
        std::fs::write(
            store.runs_dir().join(format!("{}.jsonl", bad.id)),
            [0xFF, 0xFE, b'\n'],
        )
        .unwrap();

        let decision = store.plan_tick(base + 3600).unwrap();
        assert!(decision.due.iter().any(|d| d.job_id == good.id));
    }

    #[test]
    fn fast_noop_tick_never_rewrites_schedule_index_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        add_job(&store, "weekly", "0 0 * * 0", base);
        let raw_before = std::fs::read(store.index_path()).unwrap();

        assert!(store.try_fast_noop_tick(base + 120));
        let raw_after = std::fs::read(store.index_path()).unwrap();
        assert_eq!(raw_before, raw_after);
        assert_eq!(store.read_heartbeat(), Some(base + 120));
    }

    #[test]
    fn resume_with_updated_effective_from_does_not_replay_paused_slots() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T08:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        let job = add_job(&store, "morning", "0 9 * * *", base);
        assert!(store.try_fast_noop_tick(base + 60));

        // Pause at 08:05, resume at 14:00 (setting effective_from = 14:00).
        let resume_at = base + 6 * 3600;
        store
            .update_registry(resume_at, |reg| {
                let slot = reg.jobs.iter_mut().find(|j| j.id == job.id).unwrap();
                slot.enabled = true;
                slot.effective_from = resume_at;
                Ok(())
            })
            .unwrap();

        let decision = store.plan_tick(resume_at + 60).unwrap();
        assert!(decision.due.is_empty());
    }

    #[test]
    fn timezone_change_invalidates_fast_noop_tick_and_flags_tz_changed() {
        let dir = tempfile::tempdir().unwrap();
        let store = CronStore::new(dir.path());
        let base = "2026-06-15T10:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .as_second();
        add_job(&store, "hourly", "0 * * * *", base);

        let mut stale = store.read_index().unwrap();
        stale.local_tz_hash ^= 0xDEAD_BEEF;
        store.write_index(stale).unwrap();

        assert!(!store.try_fast_noop_tick(base + 60));
        let decision = store.plan_tick(base + 60).unwrap();
        assert!(decision.tz_changed);
    }
}
