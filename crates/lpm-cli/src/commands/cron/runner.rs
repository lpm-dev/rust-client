//! Unattended execution engine (`lpm internal-cron-run` and `lpm cron run`).
//!
//! Enforces per-job kernel locking (`fd-lock`), overlap policies, slot
//! idempotency, directory safety + identity checks, clean minimal base env +
//! installed pinned runtimes + runtime `lpm env`/Vault resolution, streaming
//! secret redaction into bounded `0600` logs, and timeout process-tree kill.

use super::platform::cron_err_to_lpm;
use super::tick::current_utc_secs;
use fd_lock::RwLock;
use lpm_common::LpmError;
use lpm_common::secret_mask::{ActiveStreamMasker, PatternSet, SecretInput};
use lpm_cron::{
    CronJob, CronStore, CronTarget, JobScope, LogPolicy, MAX_LOG_BYTES_PER_RUN, OverlapPolicy,
    RunRecord, RunStatus, RunTrigger, append_run_record, has_scheduled_slot_run, open_lock_file,
    prune_job_logs, verify_safe_project_dir,
};
use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TAIL_CAP_RATIO_NUM: usize = 1;
const TAIL_CAP_RATIO_DEN: usize = 4;

/// Result of resolving an `--env` profile for dry-resolve checks (`cron add`)
/// or live execution (`internal-cron-run`).
pub(crate) struct ResolvedCronEnv {
    pub vars: HashMap<String, String>,
    pub vault_keys: Vec<String>,
    pub pattern_set: Option<Arc<PatternSet>>,
}

/// Resolve an optional project env profile non-interactively (no personal
/// overrides, no interactive Vault/Touch ID prompts).
pub(crate) fn resolve_unattended_env(
    project_dir: &Path,
    env_profile: Option<&str>,
) -> Result<ResolvedCronEnv, LpmError> {
    let config = lpm_runner::lpm_json::read_lpm_json(project_dir).map_err(|message| {
        LpmError::Cron {
            code: "cron.env_unresolvable",
            message: format!("failed to parse lpm.json: {message}"),
        }
    })?;
    let Some(profile) = env_profile else {
        return Ok(ResolvedCronEnv {
            vars: HashMap::new(),
            vault_keys: Vec::new(),
            pattern_set: None,
        });
    };

    let child = lpm_runner::dotenv::load_project_env_with_config_and_context(
        project_dir,
        Some(profile),
        config.as_ref(),
        lpm_env::EnvStage::Runtime,
        None,
        lpm_runner::dotenv::OverridePolicy::Exclude,
    )
    .map_err(|error| LpmError::Cron {
        code: "cron.env_unresolvable",
        message: format!("failed to resolve env profile `{profile}`: {error}"),
    })?;

    let vault_keys = child.vault_keys().to_vec();
    let hidden_keys = child.hidden_keys().clone();
    let vars = child.into_vars();

    let mut secret_inputs = Vec::new();
    let schema = config.as_ref().and_then(|c| c.env_schema.as_ref());

    for (key, value) in &vars {
        let is_vault = vault_keys.iter().any(|k| k == key);
        let is_hidden = hidden_keys.contains(key);
        let is_schema_secret = schema
            .and_then(|s| s.vars.get(key))
            .is_some_and(|rule| rule.secret);
        if (is_vault || is_hidden || is_schema_secret) && !value.is_empty() {
            secret_inputs.push(SecretInput::value(key, value.as_str()));
        }
    }

    let pattern_set = if secret_inputs.is_empty() {
        None
    } else {
        Some(PatternSet::build(&secret_inputs))
    };

    Ok(ResolvedCronEnv {
        vars,
        vault_keys,
        pattern_set,
    })
}

/// Execute a single registered job by ID using the full unattended runner.
pub(crate) fn execute_job_by_id(
    lpm_home: &Path,
    job_id: &str,
    slot_utc: i64,
    trigger: RunTrigger,
    follow_stdout: bool,
) -> Result<RunRecord, LpmError> {
    let store = CronStore::new(lpm_home);
    store.ensure_layout().map_err(cron_err_to_lpm)?;
    let registry = store.load_registry().map_err(cron_err_to_lpm)?;
    let job = registry
        .jobs
        .iter()
        .find(|j| j.id == job_id)
        .cloned()
        .ok_or_else(|| LpmError::Cron {
            code: "cron.job_not_found",
            message: format!("cron job `{job_id}` not found"),
        })?;

    execute_job(&store, lpm_home, &job, slot_utc, trigger, follow_stdout)
}

pub(crate) fn execute_job(
    store: &CronStore,
    lpm_home: &Path,
    job: &CronJob,
    slot_utc: i64,
    trigger: RunTrigger,
    follow_stdout: bool,
) -> Result<RunRecord, LpmError> {
    let started_at_utc = current_utc_secs();
    let run_id = format!("{}-{}", started_at_utc, std::process::id());
    let lpm_version = crate::build_version::version().to_string();

    let lock_path = store.job_lock_path(&job.id);
    let pid_path = store.locks_dir().join(format!("{}.pid", job.id));
    if job.overlap == OverlapPolicy::Replace {
        wait_for_replace_release(&lock_path, &pid_path)?;
    }
    let lock_file = open_lock_file(&lock_path).map_err(cron_err_to_lpm)?;
    let mut lock = RwLock::new(lock_file);
    let _lock_guard = match lock.try_write() {
        Ok(guard) => guard,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            let reason = match job.overlap {
                OverlapPolicy::Skip => "previous run is still active",
                OverlapPolicy::Replace => "previous run did not exit before replace timeout",
            };
            let record = quick_record(
                &run_id,
                &job.id,
                slot_utc,
                started_at_utc,
                RunStatus::SkippedOverlap,
                trigger,
                Some(reason.to_string()),
                &lpm_version,
            );
            let _ = append_run_record(&store.runs_dir(), &record);
            return Ok(record);
        }
        Err(error) => return Err(LpmError::Io(error)),
    };

    // Idempotency guard for scheduled/catch-up fires under the per-job lock.
    if trigger != RunTrigger::Manual
        && has_scheduled_slot_run(&store.runs_dir(), &job.id, slot_utc).unwrap_or(false)
    {
        return Ok(quick_record(
            &run_id,
            &job.id,
            slot_utc,
            started_at_utc,
            RunStatus::SkippedOverlap,
            trigger,
            Some("scheduled slot already executed".to_string()),
            &lpm_version,
        ));
    }

    // Validate working directory & identity.
    let work_dir = match &job.scope {
        JobScope::Global => dirs::home_dir().unwrap_or_else(|| lpm_home.to_path_buf()),
        JobScope::Project { root, identity, .. } => {
            if let Err(error) = verify_safe_project_dir(root) {
                let record = quick_record(
                    &run_id,
                    &job.id,
                    slot_utc,
                    started_at_utc,
                    RunStatus::SkippedProjectMissing,
                    trigger,
                    Some(error.to_string()),
                    &lpm_version,
                );
                let _ = append_run_record(&store.runs_dir(), &record);
                return Ok(record);
            }
            if let Some(expected) = identity
                && !expected.matches(root)
            {
                let record = quick_record(
                    &run_id,
                    &job.id,
                    slot_utc,
                    started_at_utc,
                    RunStatus::SkippedProjectMissing,
                    trigger,
                    Some(format!(
                        "project directory {} changed identity since registration",
                        root.display()
                    )),
                    &lpm_version,
                );
                let _ = append_run_record(&store.runs_dir(), &record);
                return Ok(record);
            }
            root.clone()
        }
    };

    // Apply random bounded jitter on scheduled runs (skipped on manual `lpm cron run`).
    if trigger != RunTrigger::Manual && job.jitter_secs > 0 {
        let jitter_ms = rand::random::<u64>() % (job.jitter_secs.saturating_mul(1000).max(1));
        std::thread::sleep(Duration::from_millis(jitter_ms));
    }

    // Resolve env profile at fire time without interactive prompts.
    let resolved_env = if job.env_profile.is_some() {
        match resolve_unattended_env(&work_dir, job.env_profile.as_deref()) {
            Ok(env) => env,
            Err(error) => {
                let msg = error.to_string();
                let status = if msg.to_ascii_lowercase().contains("locked")
                    || msg.to_ascii_lowercase().contains("keychain")
                    || msg.to_ascii_lowercase().contains("touch id")
                {
                    RunStatus::SecretsLocked
                } else {
                    RunStatus::EnvUnresolvable
                };
                let record = quick_record(
                    &run_id,
                    &job.id,
                    slot_utc,
                    started_at_utc,
                    status,
                    trigger,
                    Some(msg),
                    &lpm_version,
                );
                let _ = append_run_record(&store.runs_dir(), &record);
                return Ok(record);
            }
        }
    } else {
        ResolvedCronEnv {
            vars: HashMap::new(),
            vault_keys: Vec::new(),
            pattern_set: None,
        }
    };

    let child_env = build_unattended_environment(
        lpm_home,
        &work_dir,
        job,
        &run_id,
        slot_utc,
        trigger,
        &resolved_env.vars,
    );

    let (program, args) = build_target_invocation(&work_dir, job)?;

    let pid_file_path = store.locks_dir().join(format!("{}.pid", job.id));
    let log_dir = store.job_logs_dir(&job.id);
    let log_file_name = match job.log_policy {
        LogPolicy::MetadataOnly => None,
        LogPolicy::Redacted | LogPolicy::Full => {
            lpm_cron::ensure_private_directory(&log_dir).map_err(cron_err_to_lpm)?;
            Some(format!("{run_id}.log"))
        }
    };
    let log_full_path = log_file_name.as_ref().map(|name| log_dir.join(name));

    let exec_start = Instant::now();
    let outcome = run_child_with_timeout_and_logs(
        &program,
        &args,
        &work_dir,
        &child_env,
        Duration::from_secs(job.timeout_secs.max(1)),
        &pid_file_path,
        log_full_path.as_deref(),
        job.log_policy,
        resolved_env.pattern_set,
        follow_stdout,
    );
    let _ = std::fs::remove_file(&pid_file_path);

    let ended_at_utc = current_utc_secs();
    let duration_ms = exec_start.elapsed().as_millis() as u64;

    let record = match outcome {
        Ok(res) => RunRecord {
            run_id,
            job_id: job.id.clone(),
            slot_utc,
            started_at_utc,
            ended_at_utc,
            duration_ms,
            exit_code: res.exit_code,
            signal: res.signal,
            status: if res.timed_out {
                RunStatus::TimedOut
            } else if res.exit_code == Some(0) {
                RunStatus::Succeeded
            } else {
                RunStatus::Failed
            },
            trigger,
            message: if res.timed_out {
                Some(format!("timed out after {}s", job.timeout_secs))
            } else {
                None
            },
            log_file: log_file_name,
            lpm_version,
        },
        Err(error) => RunRecord {
            run_id,
            job_id: job.id.clone(),
            slot_utc,
            started_at_utc,
            ended_at_utc,
            duration_ms,
            exit_code: None,
            signal: None,
            status: RunStatus::SpawnFailed,
            trigger,
            message: Some(error.to_string()),
            log_file: log_file_name,
            lpm_version,
        },
    };

    append_run_record(&store.runs_dir(), &record).map_err(cron_err_to_lpm)?;
    let _ = prune_job_logs(&log_dir);

    Ok(record)
}

#[allow(clippy::too_many_arguments)]
fn quick_record(
    run_id: &str,
    job_id: &str,
    slot_utc: i64,
    started_at_utc: i64,
    status: RunStatus,
    trigger: RunTrigger,
    message: Option<String>,
    lpm_version: &str,
) -> RunRecord {
    RunRecord {
        run_id: run_id.to_string(),
        job_id: job_id.to_string(),
        slot_utc,
        started_at_utc,
        ended_at_utc: started_at_utc,
        duration_ms: 0,
        exit_code: None,
        signal: None,
        status,
        trigger,
        message,
        log_file: None,
        lpm_version: lpm_version.to_string(),
    }
}

/// Assemble a clean, deterministic unattended environment: minimal OS base,
/// pinned installed runtime dirs, `node_modules/.bin`, `$LPM_HOME/bin`,
/// resolved `--env` profile, and `LPM_CRON_*` metadata.
fn build_unattended_environment(
    lpm_home: &Path,
    work_dir: &Path,
    job: &CronJob,
    run_id: &str,
    slot_utc: i64,
    trigger: RunTrigger,
    profile_vars: &HashMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();

    // Minimal clean base environment (never snapshots arbitrary caller shell secrets).
    let base_keys: &[&str] = if cfg!(windows) {
        &[
            "USERPROFILE",
            "USERNAME",
            "HOMEDRIVE",
            "HOMEPATH",
            "TEMP",
            "TMP",
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "APPDATA",
            "LOCALAPPDATA",
        ]
    } else {
        &["HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "SHELL"]
    };
    for key in base_keys {
        if let Ok(val) = std::env::var(key)
            && !val.is_empty()
        {
            env.insert((*key).to_string(), val);
        }
    }

    // Build deterministic PATH:
    // 1. project node_modules/.bin (bounded to project root)
    // 2. installed pinned Node / Bun runtimes (no implicit network download)
    // 3. $LPM_HOME/bin
    // 4. system default PATH
    let mut path_entries: Vec<PathBuf> = Vec::new();
    if let JobScope::Project { root, .. } = &job.scope {
        if let Ok(bin_dirs) = lpm_runner::bin_path::find_bin_dirs_bounded(work_dir, root) {
            path_entries.extend(bin_dirs);
        }
        append_installed_pinned_runtimes(root, &mut path_entries);
    }

    let lpm_bin = lpm_home.join("bin");
    if lpm_bin.is_dir() {
        path_entries.push(lpm_bin);
    }

    if let Some(sys_path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&sys_path) {
            if !path_entries.contains(&dir) {
                path_entries.push(dir);
            }
        }
    } else if !cfg!(windows) {
        for dir in ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"] {
            path_entries.push(PathBuf::from(dir));
        }
    }

    if let Ok(joined) = std::env::join_paths(&path_entries) {
        env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
    }

    env.insert("LPM_HOME".to_string(), lpm_home.display().to_string());
    // Ensure child invocations never trigger interactive prompts or auto-downloads.
    env.insert("CI".to_string(), "1".to_string());

    for (k, v) in profile_vars {
        env.insert(k.clone(), v.clone());
    }

    let trigger_str = match trigger {
        RunTrigger::Schedule => "schedule",
        RunTrigger::CatchUp => "catch_up",
        RunTrigger::Manual => "manual",
    };
    env.insert("LPM_CRON".to_string(), "1".to_string());
    env.insert("LPM_CRON_NAME".to_string(), job.name.clone());
    env.insert("LPM_CRON_ID".to_string(), job.id.clone());
    env.insert("LPM_CRON_SCHEDULE".to_string(), job.schedule.clone());
    env.insert("LPM_CRON_SCHEDULED_TIME".to_string(), slot_utc.to_string());
    env.insert("LPM_CRON_RUN_ID".to_string(), run_id.to_string());
    env.insert("LPM_CRON_TRIGGER".to_string(), trigger_str.to_string());

    env
}

fn append_installed_pinned_runtimes(project_root: &Path, path_entries: &mut Vec<PathBuf>) {
    let config = lpm_runner::lpm_json::read_lpm_json(project_root)
        .ok()
        .flatten();
    let node_spec = config
        .as_ref()
        .and_then(|c| c.runtime.get("node"))
        .map(String::as_str);
    if let Ok(Some(detected)) =
        lpm_runtime::detect::detect_node_version_with_lpm_json_spec(project_root, node_spec)
        && let Ok(installed) = lpm_runtime::node::list_installed()
        && let Some(ver) = lpm_runtime::node::find_matching_installed(&detected.spec, &installed)
        && let Ok(bin_dir) = lpm_runtime::node::node_bin_dir(&ver)
        && bin_dir.is_dir()
    {
        path_entries.push(bin_dir);
    }

    let bun_spec = config
        .as_ref()
        .and_then(|c| c.runtime.get("bun"))
        .map(String::as_str);
    if let Some(detected) = lpm_runtime::detect::detect_bun_version_with_lpm_json_spec(bun_spec)
        && let Ok(installed) = lpm_runtime::bun::list_installed()
        && let Some(ver) = lpm_runtime::bun::find_matching_installed(&detected.spec, &installed)
        && let Ok(bin_dir) = lpm_runtime::bun::bun_bin_dir(&ver)
        && bin_dir.is_dir()
    {
        path_entries.push(bin_dir);
    }
}

fn wait_for_replace_release(lock_path: &Path, pid_file: &Path) -> Result<(), LpmError> {
    let probe_file = open_lock_file(lock_path).map_err(cron_err_to_lpm)?;
    let mut probe = RwLock::new(probe_file);
    if probe.try_write().is_ok() {
        return Ok(());
    }
    drop(probe);

    terminate_existing_pid(pid_file);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let f = open_lock_file(lock_path).map_err(cron_err_to_lpm)?;
        let mut l = RwLock::new(f);
        if l.try_write().is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn build_target_invocation(
    work_dir: &Path,
    job: &CronJob,
) -> Result<(String, Vec<String>), LpmError> {
    let current_lpm = std::env::current_exe()
        .map_err(LpmError::Io)?
        .display()
        .to_string();

    match &job.target {
        CronTarget::Exec { program, args } => Ok((program.clone(), args.clone())),
        CronTarget::Lpm { args } => Ok((current_lpm, args.clone())),
        CronTarget::Script { name, args } => {
            let mut cmd_args = vec!["run".to_string()];
            if let JobScope::Project {
                filter: Some(filter),
                ..
            } = &job.scope
            {
                cmd_args.push("--filter".to_string());
                cmd_args.push(filter.clone());
            }
            cmd_args.push("--no-cache".to_string());
            cmd_args.push(name.clone());
            if !args.is_empty() {
                cmd_args.push("--".to_string());
                cmd_args.extend(args.iter().cloned());
            }
            Ok((current_lpm, cmd_args))
        }
        CronTarget::Task { name, cached } => {
            let mut cmd_args = vec!["run".to_string()];
            if let JobScope::Project {
                filter: Some(filter),
                ..
            } = &job.scope
            {
                cmd_args.push("--filter".to_string());
                cmd_args.push(filter.clone());
            }
            if !*cached {
                cmd_args.push("--no-cache".to_string());
            }
            cmd_args.push(name.clone());
            Ok((current_lpm, cmd_args))
        }
        CronTarget::File { path, args } => {
            let resolved = if path.is_absolute() {
                path.clone()
            } else {
                work_dir.join(path)
            };
            let mut cmd_args = vec!["__run-file".to_string(), resolved.display().to_string()];
            cmd_args.extend(args.iter().cloned());
            Ok((current_lpm, cmd_args))
        }
    }
}

struct ChildOutcome {
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
}

#[allow(clippy::too_many_arguments)]
fn run_child_with_timeout_and_logs(
    program: &str,
    args: &[String],
    work_dir: &Path,
    env: &BTreeMap<String, String>,
    timeout: Duration,
    pid_file_path: &Path,
    log_path: Option<&Path>,
    log_policy: LogPolicy,
    pattern_set: Option<Arc<PatternSet>>,
    follow_stdout: bool,
) -> Result<ChildOutcome, LpmError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(work_dir)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(super::tick::WINDOWS_CRON_CREATION_FLAGS);
    }

    #[cfg(windows)]
    let process_job = lpm_common::process_job::ProcessJob::new().ok();

    let mut child = cmd.spawn().map_err(LpmError::Io)?;
    let child_pid = child.id();
    let _ = std::fs::write(pid_file_path, child_pid.to_string());

    #[cfg(windows)]
    if let Some(ref job_obj) = process_job {
        let _ = job_obj.assign(&child);
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let log_writer = Arc::new(std::sync::Mutex::new(BoundedLogWriter::new(
        log_path,
        log_policy,
        pattern_set,
        follow_stdout,
    )?));

    let out_handle = stdout.map(|pipe| {
        let writer = Arc::clone(&log_writer);
        std::thread::spawn(move || pump_pipe(pipe, writer))
    });
    let err_handle = stderr.map(|pipe| {
        let writer = Arc::clone(&log_writer);
        std::thread::spawn(move || pump_pipe(pipe, writer))
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait().map_err(LpmError::Io)? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(windows)]
                    if let Some(ref job_obj) = process_job {
                        let _ = job_obj.end(Duration::from_secs(10));
                    }
                    terminate_child_tree(&mut child);
                    break child.wait().map_err(LpmError::Io)?;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };

    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    if let Ok(mut guard) = log_writer.lock() {
        let _ = guard.finish();
    }

    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    };
    #[cfg(not(unix))]
    let signal = None;

    Ok(ChildOutcome {
        exit_code: status.code(),
        signal,
        timed_out,
    })
}

fn pump_pipe<R: Read>(mut reader: R, writer: Arc<std::sync::Mutex<BoundedLogWriter>>) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut guard) = writer.lock() {
                    let _ = guard.write_chunk(&buf[..n]);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Bounded `0600` log writer keeping head + tail within `MAX_LOG_BYTES_PER_RUN`
/// while streaming chunks through `ActiveStreamMasker` when `LogPolicy::Redacted`.
struct BoundedLogWriter {
    file: Option<std::fs::File>,
    masker: Option<ActiveStreamMasker>,
    follow_stdout: bool,
    head_cap: usize,
    tail_cap: usize,
    written_head: usize,
    truncated_bytes: usize,
    tail_ring: std::collections::VecDeque<u8>,
}

impl BoundedLogWriter {
    fn new(
        path: Option<&Path>,
        policy: LogPolicy,
        pattern_set: Option<Arc<PatternSet>>,
        follow_stdout: bool,
    ) -> Result<Self, LpmError> {
        let file = match (path, policy) {
            (Some(p), LogPolicy::Redacted | LogPolicy::Full) => {
                let mut opts = OpenOptions::new();
                opts.create(true).write(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let f = opts.open(p).map_err(LpmError::Io)?;
                #[cfg(windows)]
                {
                    let _ = lpm_common::owner_only::protect_file(&f);
                }
                Some(f)
            }
            _ => None,
        };

        let masker = match (policy, pattern_set) {
            (LogPolicy::Redacted, Some(ps)) => Some(ActiveStreamMasker::from_pattern_set(ps)),
            _ => None,
        };

        let tail_cap = (MAX_LOG_BYTES_PER_RUN * TAIL_CAP_RATIO_NUM) / TAIL_CAP_RATIO_DEN;
        let head_cap = MAX_LOG_BYTES_PER_RUN.saturating_sub(tail_cap);

        Ok(Self {
            file,
            masker,
            follow_stdout,
            head_cap,
            tail_cap,
            written_head: 0,
            truncated_bytes: 0,
            tail_ring: std::collections::VecDeque::new(),
        })
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        if let Some(ref mut masker) = self.masker {
            let mut masked = Vec::with_capacity(chunk.len());
            masker.feed(chunk, &mut masked);
            self.emit_bytes(&masked)
        } else {
            self.emit_bytes(chunk)
        }
    }

    fn finish(&mut self) -> std::io::Result<()> {
        if let Some(ref mut masker) = self.masker {
            let mut masked = Vec::new();
            masker.finish(&mut masked);
            self.emit_bytes(&masked)?;
        }
        if let Some(ref mut file) = self.file {
            if self.truncated_bytes > 0 {
                let notice = format!(
                    "\n--- [lpm cron: omitted {} bytes to stay within {} MiB log cap] ---\n",
                    self.truncated_bytes,
                    MAX_LOG_BYTES_PER_RUN / (1024 * 1024)
                );
                file.write_all(notice.as_bytes())?;
                let (a, b) = self.tail_ring.as_slices();
                file.write_all(a)?;
                file.write_all(b)?;
            }
            file.flush()?;
        }
        Ok(())
    }

    fn emit_bytes(&mut self, data: &[u8]) -> std::io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.follow_stdout {
            let _ = std::io::stdout().write_all(data);
            let _ = std::io::stdout().flush();
        }
        let Some(ref mut file) = self.file else {
            return Ok(());
        };

        if self.written_head < self.head_cap {
            let take = (self.head_cap - self.written_head).min(data.len());
            file.write_all(&data[..take])?;
            self.written_head += take;
            if take < data.len() {
                self.push_tail(&data[take..]);
            }
        } else {
            self.push_tail(data);
        }
        Ok(())
    }

    fn push_tail(&mut self, data: &[u8]) {
        for &b in data {
            if self.tail_ring.len() == self.tail_cap {
                self.tail_ring.pop_front();
                self.truncated_bytes += 1;
            }
            self.tail_ring.push_back(b);
        }
    }
}

#[cfg(unix)]
fn terminate_child_tree(child: &mut Child) {
    let pgid = -(child.id() as libc::pid_t);
    // SAFETY: child was placed in its own process group (`process_group(0)`).
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }
    let grace = Instant::now() + Duration::from_secs(10);
    while Instant::now() < grace {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe {
        libc::kill(pgid, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn terminate_child_tree(child: &mut Child) {
    let _ = child.kill();
}

#[cfg(unix)]
fn terminate_existing_pid(pid_file: &Path) {
    let Ok(raw) = std::fs::read_to_string(pid_file) else {
        return;
    };
    let Ok(pid) = raw.trim().parse::<i32>() else {
        return;
    };
    if pid <= 1 {
        return;
    }
    // SAFETY: target process was spawned in its own process group.
    unsafe {
        libc::kill(-pid, libc::SIGTERM);
    }
    std::thread::sleep(Duration::from_millis(500));
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn terminate_existing_pid(_pid_file: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_log_writer_redacts_secrets_and_sets_owner_only_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("run.log");
        let secret = "super-secret-cron-token-998877";
        let patterns = PatternSet::build(&[SecretInput::value("API_TOKEN", secret)]);

        let mut writer = BoundedLogWriter::new(
            Some(&log_path),
            LogPolicy::Redacted,
            Some(patterns),
            false,
        )
        .unwrap();
        writer
            .write_chunk(format!("starting job with token={secret}\n").as_bytes())
            .unwrap();
        writer.finish().unwrap();

        let text = std::fs::read_to_string(&log_path).unwrap();
        assert!(!text.contains(secret), "secret leaked into cron log: {text}");
        assert!(text.contains("[hidden:API_TOKEN]"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
