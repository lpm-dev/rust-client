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
const PIPE_DRAIN_GRACE_NORMAL: Duration = Duration::from_secs(2);
const PIPE_DRAIN_GRACE_TIMEOUT: Duration = Duration::from_secs(1);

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
    let config = lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract(project_dir)
        .map_err(|message| LpmError::Cron {
            code: "cron.env_unresolvable",
            message: format!("failed to parse lpm.json: {message}"),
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
    let schema = config.as_ref().and_then(|c| c.env_schema.as_ref());

    let mut secret_inputs = Vec::new();
    for (key, value) in child.vars() {
        let is_vault = vault_keys.iter().any(|k| k == key);
        let is_hidden = child.is_value_hidden(key, value) || hidden_keys.contains(key);
        let is_schema_secret = schema
            .and_then(|s| s.vars.get(key))
            .is_some_and(|rule| rule.secret);
        if (is_vault || is_hidden || is_schema_secret) && !value.is_empty() {
            secret_inputs.push(SecretInput::value(key, value.as_str()));
        }
    }
    let vars = child.into_vars();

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
    let lpm_version = lpm_cli_self_update::build_version::version().to_string();

    let lock_path = store.job_lock_path(&job.id);
    let pid_path = store.locks_dir().join(format!("{}.pid", job.id));
    let replace_marker_path = store.locks_dir().join(format!("{}.replace", job.id));
    if job.overlap == OverlapPolicy::Replace {
        wait_for_replace_release(
            lpm_home,
            &job.id,
            &run_id,
            &lock_path,
            &pid_path,
            &replace_marker_path,
        )?;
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

    // Clear any stale pid or replace marker immediately upon owning the lock so
    // a concurrent `--overlap replace` cannot signal an unrelated recycled
    // process group and an unused replace marker cannot leak onto this run.
    let _ = std::fs::remove_file(&pid_path);
    let _ = std::fs::remove_file(&replace_marker_path);

    // Re-check whether a scheduled job was paused or deleted while waiting on lock.
    if trigger != RunTrigger::Manual && !is_job_still_enabled(store, &job.id) {
        return Ok(quick_record(
            &run_id,
            &job.id,
            slot_utc,
            started_at_utc,
            RunStatus::SkippedOverlap,
            trigger,
            Some("job was paused or removed before execution".to_string()),
            &lpm_version,
        ));
    }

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
        if !is_job_still_enabled(store, &job.id) {
            return Ok(quick_record(
                &run_id,
                &job.id,
                slot_utc,
                started_at_utc,
                RunStatus::SkippedOverlap,
                trigger,
                Some("job was paused or removed during jitter delay".to_string()),
                &lpm_version,
            ));
        }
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

    // Enforce Vault confirmation at runtime: if new Vault keys appeared since
    // registration or confirmation was never granted, fail closed.
    if !job.vault_keys_approved(&resolved_env.vault_keys) {
        let record = quick_record(
            &run_id,
            &job.id,
            slot_utc,
            started_at_utc,
            RunStatus::SkippedNeedsApproval,
            trigger,
            Some(format!(
                "profile `{}` now injects unapproved Vault secret(s); re-confirm with `lpm cron update {} --env {}`",
                job.env_profile.as_deref().unwrap_or("default"),
                job.name,
                job.env_profile.as_deref().unwrap_or("default"),
            )),
            &lpm_version,
        );
        let _ = append_run_record(&store.runs_dir(), &record);
        return Ok(record);
    }

    let child_env = build_unattended_environment(
        lpm_home,
        &work_dir,
        job,
        &run_id,
        slot_utc,
        trigger,
        &resolved_env.vars,
    );

    let (program, args) = match build_target_invocation(&work_dir, job, &child_env) {
        Ok(invocation) => invocation,
        Err(error) => {
            let record = quick_record(
                &run_id,
                &job.id,
                slot_utc,
                started_at_utc,
                RunStatus::SpawnFailed,
                trigger,
                Some(error.to_string()),
                &lpm_version,
            );
            let _ = append_run_record(&store.runs_dir(), &record);
            return Ok(record);
        }
    };

    let pid_file_path = store.locks_dir().join(format!("{}.pid", job.id));
    let log_dir = store.job_logs_dir(&job.id);
    let active_marker_path = log_dir.join(".active");
    let log_file_name = match job.log_policy {
        LogPolicy::MetadataOnly => None,
        LogPolicy::Redacted | LogPolicy::Full => {
            lpm_cron::ensure_private_directory(&log_dir).map_err(cron_err_to_lpm)?;
            Some(format!("{run_id}.log"))
        }
    };
    let log_full_path = log_file_name.as_ref().map(|name| log_dir.join(name));
    if let Some(ref name) = log_file_name {
        let _ = std::fs::write(&active_marker_path, name.as_bytes());
    }

    let exec_start = Instant::now();
    let outcome = run_child_with_timeout_and_logs(
        lpm_home,
        &job.id,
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
    let _ = std::fs::remove_file(&active_marker_path);

    let replaced_by = read_and_clear_replace_marker(&replace_marker_path, &run_id);

    let ended_at_utc = current_utc_secs();
    let duration_ms = exec_start.elapsed().as_millis() as u64;

    let record = match outcome {
        Ok(res) => {
            let (status, message) = if res.timed_out {
                (
                    RunStatus::TimedOut,
                    Some(format!("timed out after {}s", job.timeout_secs)),
                )
            } else if res.exit_code == Some(0) {
                (RunStatus::Succeeded, None)
            } else if let Some(by_run_id) = replaced_by {
                (
                    RunStatus::Replaced,
                    Some(format!("replaced by newer run {by_run_id}")),
                )
            } else {
                (RunStatus::Failed, None)
            };
            RunRecord {
                run_id,
                job_id: job.id.clone(),
                slot_utc,
                started_at_utc,
                ended_at_utc,
                duration_ms,
                exit_code: res.exit_code,
                signal: res.signal,
                status,
                trigger,
                message,
                log_file: log_file_name,
                lpm_version,
            }
        }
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
            "SYSTEMDRIVE",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
        ]
    } else {
        &[
            "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "SHELL",
        ]
    };
    for key in base_keys {
        if let Ok(val) = std::env::var(key)
            && !val.is_empty()
        {
            env.insert((*key).to_string(), val);
        }
    }

    // Build deterministic PATH:
    // 1. project node_modules/.bin (only for Script/Task/File, never bare Exec)
    // 2. installed pinned Node / Bun runtimes (no implicit network download)
    // 3. $LPM_HOME/bin
    // 4. system PATH + standard per-OS tool directories (covers minimal launchd PATH)
    let mut path_entries: Vec<PathBuf> = Vec::new();
    let allow_node_modules_bin = !matches!(job.target, CronTarget::Exec { .. });
    if let JobScope::Project { root, .. } = &job.scope {
        if allow_node_modules_bin
            && let Ok(bin_dirs) = lpm_runner::bin_path::find_bin_dirs_bounded(work_dir, root)
        {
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
            if !dir.as_os_str().is_empty() && !path_entries.contains(&dir) {
                path_entries.push(dir);
            }
        }
    }
    if !cfg!(windows) {
        let mut standard_dirs: Vec<PathBuf> = vec![
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/opt/homebrew/sbin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
            PathBuf::from("/usr/sbin"),
            PathBuf::from("/sbin"),
        ];
        if let Some(home) = dirs::home_dir() {
            standard_dirs.insert(0, home.join(".local").join("bin"));
        }
        for dir in standard_dirs {
            if dir.is_dir() && !path_entries.contains(&dir) {
                path_entries.push(dir);
            }
        }
    }

    if let Ok(joined) = std::env::join_paths(&path_entries) {
        env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
    }

    env.insert("LPM_HOME".to_string(), lpm_home.display().to_string());
    // Ensure child invocations never trigger interactive prompts or auto-downloads.
    env.insert("CI".to_string(), "1".to_string());
    if !matches!(job.target, CronTarget::Exec { .. }) {
        // Tell nested `lpm run` / `lpm __run-file` that cron has already resolved
        // and Vault-approved the unattended environment so it does not reload
        // personal overrides or unapproved Vault profiles.
        env.insert("LPM_CRON_ENV_PRELOADED".to_string(), "1".to_string());
    }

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
    let config = match lpm_runner::lpm_json::read_lpm_json(project_root) {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!(
                project_root = %project_root.display(),
                error = %error,
                "failed to parse lpm.json while resolving pinned runtimes for cron job"
            );
            None
        }
    };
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

fn is_job_still_enabled(store: &CronStore, job_id: &str) -> bool {
    store
        .load_registry()
        .ok()
        .is_some_and(|reg| reg.jobs.iter().any(|j| j.id == job_id && j.enabled))
}

fn read_and_clear_replace_marker(path: &Path, self_run_id: &str) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let _ = std::fs::remove_file(path);
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == self_run_id {
        return None;
    }
    Some(trimmed.to_string())
}

fn wait_for_replace_release(
    lpm_home: &Path,
    job_id: &str,
    replacing_run_id: &str,
    lock_path: &Path,
    pid_file: &Path,
    replace_marker_path: &Path,
) -> Result<(), LpmError> {
    let probe_file = open_lock_file(lock_path).map_err(cron_err_to_lpm)?;
    let mut probe = RwLock::new(probe_file);
    if probe.try_write().is_ok() {
        return Ok(());
    }
    drop(probe);

    let _ = lpm_common::atomic_write::write_file_atomic_with_options(
        replace_marker_path,
        replacing_run_id.as_bytes(),
        lpm_common::atomic_write::AtomicWriteOptions::new().owner_only(),
    );
    terminate_existing_run(lpm_home, job_id, pid_file);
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
    child_env: &BTreeMap<String, String>,
) -> Result<(String, Vec<String>), LpmError> {
    let current_lpm = std::env::current_exe()
        .map_err(LpmError::Io)?
        .display()
        .to_string();

    match &job.target {
        CronTarget::Exec { program, args } => {
            let resolved_prog = resolve_exec_program(work_dir, program, child_env);
            Ok((resolved_prog, args.clone()))
        }
        CronTarget::Lpm { args } => Ok((current_lpm, args.clone())),
        CronTarget::Script { name, args } => {
            let has_filter = matches!(
                &job.scope,
                JobScope::Project {
                    filter: Some(_),
                    ..
                }
            );
            if !has_filter {
                // Execute package.json scripts directly in our managed process
                // group / Job Object so `--script` is never shadowed by an
                // lpm.json task and timeout kills the script tree cleanly.
                return build_direct_package_script_invocation(work_dir, name, args);
            }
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
            cmd_args.push("--no-env-check".to_string());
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
            cmd_args.push("--no-env-check".to_string());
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

fn resolve_exec_program(
    work_dir: &Path,
    program: &str,
    child_env: &BTreeMap<String, String>,
) -> String {
    let p = Path::new(program);
    if !p.is_absolute() && (program.contains('/') || program.contains('\\')) {
        return work_dir.join(p).display().to_string();
    }
    #[cfg(windows)]
    {
        if !p.is_absolute()
            && p.extension().is_none()
            && let Some(found) = resolve_windows_pathext(program, child_env)
        {
            return found.display().to_string();
        }
    }
    let _ = child_env;
    program.to_string()
}

#[cfg(windows)]
fn resolve_windows_pathext(program: &str, child_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    let path_var = child_env.get("PATH")?;
    let pathext_raw = child_env
        .get("PATHEXT")
        .map_or(".COM;.EXE;.BAT;.CMD", String::as_str);
    let exts: Vec<&str> = pathext_raw
        .split(';')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .collect();
    for dir in std::env::split_paths(path_var) {
        let exact = dir.join(program);
        if exact.is_file() {
            return Some(exact);
        }
        for ext in &exts {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn build_direct_package_script_invocation(
    work_dir: &Path,
    name: &str,
    args: &[String],
) -> Result<(String, Vec<String>), LpmError> {
    let pkg_path = work_dir.join("package.json");
    let raw = std::fs::read_to_string(&pkg_path).map_err(|error| LpmError::Cron {
        code: "cron.project_missing",
        message: format!("failed to read {}: {error}", pkg_path.display()),
    })?;
    let manifest: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: format!("failed to parse {}: {error}", pkg_path.display()),
        })?;
    let script_body = manifest
        .get("scripts")
        .and_then(|s| s.get(name))
        .and_then(|v| v.as_str())
        .ok_or_else(|| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: format!("script `{name}` not found in {}", pkg_path.display()),
        })?;

    #[cfg(unix)]
    {
        if args.is_empty() {
            Ok((
                "/bin/sh".to_string(),
                vec!["-c".to_string(), script_body.to_string()],
            ))
        } else {
            let quoted_args: Vec<String> = args
                .iter()
                .map(|a| shlex::try_quote(a).map_or_else(|_| a.clone(), |q| q.into_owned()))
                .collect();
            let full = format!("{script_body} {}", quoted_args.join(" "));
            Ok(("/bin/sh".to_string(), vec!["-c".to_string(), full]))
        }
    }
    #[cfg(windows)]
    {
        let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string());
        let full = if args.is_empty() {
            script_body.to_string()
        } else {
            format!(
                "{script_body} {}",
                crate::user_service::quote_windows_command(args)
            )
        };
        Ok((
            comspec,
            vec!["/d".to_string(), "/s".to_string(), "/c".to_string(), full],
        ))
    }
}

struct ChildOutcome {
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
}

#[cfg(any(test, windows))]
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_job_object_name(lpm_home: &Path, job_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let canonical = std::fs::canonicalize(lpm_home).unwrap_or_else(|_| lpm_home.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    let home_hash = hex::encode(hasher.finalize());
    format!(r"Local\lpm-cron-{}-{job_id}", &home_hash[..8])
}

#[allow(clippy::too_many_arguments)]
fn run_child_with_timeout_and_logs(
    lpm_home: &Path,
    job_id: &str,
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
    // Open the log file BEFORE spawning the child so an I/O failure here can
    // never leak an untracked running child process.
    let log_writer = Arc::new(std::sync::Mutex::new(BoundedLogWriter::new(
        log_path,
        log_policy,
        follow_stdout,
    )?));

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
    let process_job = {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(
            super::tick::WINDOWS_CRON_CREATION_FLAGS | lpm_common::process_job::SUSPENDED,
        );
        let name = windows_job_object_name(lpm_home, job_id);
        lpm_common::process_job::ProcessJob::new_named(&name).map_err(LpmError::Io)?
    };
    #[cfg(not(windows))]
    let _ = (lpm_home, job_id);

    let mut child = cmd.spawn().map_err(LpmError::Io)?;

    #[cfg(windows)]
    {
        if let Err(error) = process_job
            .assign(&child)
            .and_then(|()| lpm_common::process_job::resume(&child))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LpmError::Io(error));
        }
    }

    let child_pid = child.id();
    let _ = std::fs::write(pid_file_path, child_pid.to_string());

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let mut active_pumps = 0usize;

    let make_masker = || match (log_policy, pattern_set.as_ref()) {
        (LogPolicy::Redacted, Some(ps)) => {
            Some(ActiveStreamMasker::from_pattern_set(Arc::clone(ps)))
        }
        _ => None,
    };

    if let Some(pipe) = stdout {
        active_pumps += 1;
        let writer = Arc::clone(&log_writer);
        let masker = make_masker();
        let tx = done_tx.clone();
        std::thread::spawn(move || {
            pump_pipe(pipe, masker, writer);
            let _ = tx.send(());
        });
    }
    if let Some(pipe) = stderr {
        active_pumps += 1;
        let writer = Arc::clone(&log_writer);
        let masker = make_masker();
        let tx = done_tx.clone();
        std::thread::spawn(move || {
            pump_pipe(pipe, masker, writer);
            let _ = tx.send(());
        });
    }
    drop(done_tx);

    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(7 * 86_400));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait().map_err(LpmError::Io)? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(windows)]
                    let _ = process_job.end(Duration::from_secs(10));
                    terminate_child_tree(&mut child);
                    break child.wait().map_err(LpmError::Io)?;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };

    // Wait up to a bounded grace window for stdout/stderr pumps to finish so a
    // background grandchild keeping inherited pipes open can never wedge the
    // runner and permanently hold the job lock.
    let drain_grace = if timed_out {
        PIPE_DRAIN_GRACE_TIMEOUT
    } else {
        PIPE_DRAIN_GRACE_NORMAL
    };
    let drain_deadline = Instant::now() + drain_grace;
    let mut finished_pumps = 0usize;
    while finished_pumps < active_pumps {
        let Some(remaining) = drain_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match done_rx.recv_timeout(remaining) {
            Ok(()) => finished_pumps += 1,
            Err(_) => break,
        }
    }

    if finished_pumps < active_pumps {
        // Kill lingering process-group / job descendants holding pipes open.
        #[cfg(windows)]
        let _ = process_job.end(Duration::from_secs(2));
        #[cfg(unix)]
        kill_process_group_force(child_pid);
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

fn pump_pipe<R: Read>(
    mut reader: R,
    mut masker: Option<ActiveStreamMasker>,
    writer: Arc<std::sync::Mutex<BoundedLogWriter>>,
) {
    let mut buf = [0u8; 8192];
    let mut masked = Vec::with_capacity(8192);
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = if let Some(ref mut m) = masker {
                    masked.clear();
                    m.feed(&buf[..n], &mut masked);
                    &masked[..]
                } else {
                    &buf[..n]
                };
                if !slice.is_empty()
                    && let Ok(mut guard) = writer.lock()
                {
                    let _ = guard.emit_bytes(slice);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if let Some(ref mut m) = masker {
        masked.clear();
        m.finish(&mut masked);
        if !masked.is_empty()
            && let Ok(mut guard) = writer.lock()
        {
            let _ = guard.emit_bytes(&masked);
        }
    }
}

/// Bounded `0600` log writer keeping head + tail within `MAX_LOG_BYTES_PER_RUN`.
/// Secret redaction runs in a dedicated per-stream `ActiveStreamMasker` before
/// chunks reach this writer so interleaved stdout/stderr chunks cannot split a secret.
struct BoundedLogWriter {
    file: Option<std::fs::File>,
    follow_stdout: bool,
    head_cap: usize,
    tail_cap: usize,
    written_head: usize,
    truncated_bytes: usize,
    tail_ring: std::collections::VecDeque<u8>,
}

impl BoundedLogWriter {
    fn new(path: Option<&Path>, policy: LogPolicy, follow_stdout: bool) -> Result<Self, LpmError> {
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

        let tail_cap = (MAX_LOG_BYTES_PER_RUN * TAIL_CAP_RATIO_NUM) / TAIL_CAP_RATIO_DEN;
        let head_cap = MAX_LOG_BYTES_PER_RUN.saturating_sub(tail_cap);

        Ok(Self {
            file,
            follow_stdout,
            head_cap,
            tail_cap,
            written_head: 0,
            truncated_bytes: 0,
            tail_ring: std::collections::VecDeque::new(),
        })
    }

    fn finish(&mut self) -> std::io::Result<()> {
        if let Some(ref mut file) = self.file {
            if self.truncated_bytes > 0 {
                let notice = format!(
                    "\n--- [lpm cron: omitted {} bytes to stay within {} MiB log cap] ---\n",
                    self.truncated_bytes,
                    MAX_LOG_BYTES_PER_RUN / (1024 * 1024)
                );
                file.write_all(notice.as_bytes())?;
            }
            if !self.tail_ring.is_empty() {
                let (a, b) = self.tail_ring.as_slices();
                file.write_all(a)?;
                file.write_all(b)?;
                self.tail_ring.clear();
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
fn kill_process_group_force(child_pid: u32) {
    let pgid = -(child_pid as libc::pid_t);
    if pgid >= 0 {
        return;
    }
    // SAFETY: child was placed in its own process group (`process_group(0)`).
    unsafe {
        libc::kill(pgid, libc::SIGKILL);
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
            // Leader exited; still SIGKILL any remaining descendants in the process group.
            unsafe {
                libc::kill(pgid, libc::SIGKILL);
            }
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
fn terminate_existing_run(_lpm_home: &Path, _job_id: &str, pid_file: &Path) {
    let Ok(raw) = std::fs::read_to_string(pid_file) else {
        return;
    };
    let Ok(pid) = raw.trim().parse::<i32>() else {
        return;
    };
    if pid <= 1 {
        return;
    }
    // SAFETY: target process was spawned in its own process group, and `pid_file`
    // is removed as soon as a new runner acquires the job lock.
    unsafe {
        libc::kill(-pid, libc::SIGTERM);
    }
    std::thread::sleep(Duration::from_millis(500));
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

#[cfg(windows)]
fn terminate_existing_run(lpm_home: &Path, job_id: &str, _pid_file: &Path) {
    let name = windows_job_object_name(lpm_home, job_id);
    let _ = lpm_common::process_job::terminate_named(&name);
}

#[cfg(not(any(unix, windows)))]
fn terminate_existing_run(_lpm_home: &Path, _job_id: &str, _pid_file: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_log_writer_redacts_secrets_and_sets_owner_only_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("run.log");
        let secret = "super-secret-cron-token-998877";
        let patterns = PatternSet::build(&[SecretInput::value("API_TOKEN", secret)]);

        let writer = Arc::new(std::sync::Mutex::new(
            BoundedLogWriter::new(Some(&log_path), LogPolicy::Redacted, false).unwrap(),
        ));
        let input = format!("starting job with token={secret}\n");
        pump_pipe(
            input.as_bytes(),
            Some(ActiveStreamMasker::from_pattern_set(patterns)),
            Arc::clone(&writer),
        );
        writer.lock().unwrap().finish().unwrap();

        let text = std::fs::read_to_string(&log_path).unwrap();
        assert!(
            !text.contains(secret),
            "secret leaked into cron log: {text}"
        );
        assert!(text.contains("[hidden:API_TOKEN]"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn separate_stdout_and_stderr_maskers_redact_secret_interleaved_across_streams() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("interleaved.log");
        let secret = "interleaved-vault-secret-xyz987654";
        let (first_half, second_half) = secret.split_at(secret.len() / 2);
        let patterns = PatternSet::build(&[SecretInput::value("VAULT_SECRET", secret)]);

        let writer = Arc::new(std::sync::Mutex::new(
            BoundedLogWriter::new(Some(&log_path), LogPolicy::Redacted, false).unwrap(),
        ));
        let mut out_masker = ActiveStreamMasker::from_pattern_set(Arc::clone(&patterns));
        let mut err_masker = ActiveStreamMasker::from_pattern_set(patterns);

        let mut buf = Vec::new();
        out_masker.feed(format!("out:{first_half}").as_bytes(), &mut buf);
        writer.lock().unwrap().emit_bytes(&buf).unwrap();

        buf.clear();
        err_masker.feed(b"stderr-noise\n", &mut buf);
        writer.lock().unwrap().emit_bytes(&buf).unwrap();

        buf.clear();
        out_masker.feed(format!("{second_half}\n").as_bytes(), &mut buf);
        out_masker.finish(&mut buf);
        writer.lock().unwrap().emit_bytes(&buf).unwrap();

        buf.clear();
        err_masker.finish(&mut buf);
        writer.lock().unwrap().emit_bytes(&buf).unwrap();
        writer.lock().unwrap().finish().unwrap();

        let text = std::fs::read_to_string(&log_path).unwrap();
        assert!(
            !text.contains(secret),
            "secret leaked across streams: {text}"
        );
        assert!(text.contains("[hidden:VAULT_SECRET]"));
    }

    #[test]
    fn bounded_log_writer_preserves_tail_between_head_cap_and_total_cap() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("mid.log");
        let mut writer = BoundedLogWriter::new(Some(&log_path), LogPolicy::Full, false).unwrap();

        let head = vec![b'A'; writer.head_cap];
        let tail = vec![b'B'; 1024];
        writer.emit_bytes(&head).unwrap();
        writer.emit_bytes(&tail).unwrap();
        writer.finish().unwrap();

        let written = std::fs::read(&log_path).unwrap();
        assert_eq!(written.len(), head.len() + tail.len());
        assert!(written.ends_with(&tail));
    }

    #[test]
    fn exec_target_does_not_prepend_node_modules_bin_to_path() {
        let dir = tempfile::tempdir().unwrap();
        let proj = dir.path().join("proj");
        let bin_dir = proj.join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let job = CronJob::new(
            "git-status".to_string(),
            JobScope::Project {
                root: proj.clone(),
                identity: None,
                filter: None,
            },
            "@hourly".to_string(),
            None,
            CronTarget::Exec {
                program: "git".to_string(),
                args: vec!["status".to_string()],
            },
            1_700_000_000,
        )
        .unwrap();

        let env = build_unattended_environment(
            dir.path(),
            &proj,
            &job,
            "r1",
            1_700_000_000,
            RunTrigger::Schedule,
            &HashMap::new(),
        );
        let path_val = env.get("PATH").cloned().unwrap_or_default();
        let entries: Vec<PathBuf> = std::env::split_paths(&path_val).collect();
        assert!(
            !entries.contains(&bin_dir),
            "Exec target must not prepend node_modules/.bin: {entries:?}"
        );
    }

    #[test]
    fn relative_exec_program_resolves_against_work_dir() {
        let dir = tempfile::tempdir().unwrap();
        let job = CronJob::new(
            "rel".to_string(),
            JobScope::Project {
                root: dir.path().to_path_buf(),
                identity: None,
                filter: None,
            },
            "@hourly".to_string(),
            None,
            CronTarget::Exec {
                program: "./scripts/run.sh".to_string(),
                args: vec![],
            },
            1_700_000_000,
        )
        .unwrap();

        let (program, _) = build_target_invocation(dir.path(), &job, &BTreeMap::new()).unwrap();
        assert_eq!(PathBuf::from(program), dir.path().join("./scripts/run.sh"));
    }

    #[cfg(unix)]
    #[test]
    fn background_grandchild_holding_stdout_does_not_hang_runner() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("bg.log");
        let pid_path = dir.path().join("bg.pid");
        let mut env = BTreeMap::new();
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());

        let started = Instant::now();
        let outcome = run_child_with_timeout_and_logs(
            dir.path(),
            "bg-test",
            "/bin/sh",
            &["-c".to_string(), "sleep 30 & echo done".to_string()],
            dir.path(),
            &env,
            Duration::from_secs(10),
            &pid_path,
            Some(&log_path),
            LogPolicy::Full,
            None,
            false,
        )
        .unwrap();

        assert_eq!(outcome.exit_code, Some(0));
        assert!(!outcome.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "runner hung waiting on background grandchild pipe: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn windows_job_object_name_uses_canonical_lpm_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let dot_variant = home.join(".");
        assert_eq!(
            windows_job_object_name(&home, "job-1"),
            windows_job_object_name(&dot_variant, "job-1")
        );
    }
}
