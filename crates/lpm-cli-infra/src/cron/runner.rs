//! Unattended execution engine (`lpm internal-cron-run` and `lpm cron run`).
//!
//! Enforces per-job kernel locking (`fd-lock`), overlap policies, slot
//! idempotency, directory safety + identity checks, clean minimal base env +
//! installed pinned runtimes + runtime `lpm env`/Vault resolution, streaming
//! secret redaction into bounded `0600` logs, and timeout process-tree kill.

use super::platform::{CronWarning, cron_err_to_lpm, resolve_stable_exe};
use super::tick::current_utc_secs;
use fd_lock::RwLock;
use lpm_common::LpmError;
use lpm_common::secret_mask::{ActiveStreamMasker, PatternSet, SecretInput};
use lpm_cron::{
    CronJob, CronStore, CronTarget, JobScope, LogPolicy, MAX_LOG_BYTES_PER_RUN, OverlapPolicy,
    RunRecord, RunStatus, RunTrigger, append_run_record, has_scheduled_slot_run, open_lock_file,
    prune_job_logs, verify_safe_project_dir,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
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

/// Metadata written to `logs/<job-id>/.active` while a run holds the job lock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ActiveRunMarker {
    pub run_id: String,
    pub job_id: String,
    pub slot_utc: i64,
    pub started_at_utc: i64,
    pub trigger: RunTrigger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
    pub lpm_version: String,
}

pub(crate) fn read_active_run_marker(path: &Path) -> Option<ActiveRunMarker> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<ActiveRunMarker>(trimmed).ok()
}

/// Outcome returned by executing a cron job through the unattended runner.
pub(crate) struct RunExecutionOutcome {
    pub record: RunRecord,
    pub warnings: Vec<CronWarning>,
}

/// Result of resolving an `--env` profile for dry-resolve checks (`cron add`)
/// or live execution (`internal-cron-run`).
pub(crate) struct ResolvedCronEnv {
    pub vars: HashMap<String, String>,
    pub vault_keys: Vec<String>,
    pub hidden_keys: Vec<String>,
    pub is_protected: bool,
    pub resolved_profile_key: Option<String>,
    pub pattern_set: Option<Arc<PatternSet>>,
}

/// Normalize Windows verbatim `\\?\` drive paths back to plain drive paths.
fn normalize_plain_path(path: PathBuf) -> PathBuf {
    if let Some(plain) = path.to_str().and_then(lpm_common::plain_drive_path) {
        PathBuf::from(plain)
    } else {
        path
    }
}

fn is_world_writable_dir(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).is_ok_and(|meta| meta.mode() & 0o002 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn is_node_modules_bin_dir(path: &Path) -> bool {
    let mut components = path.components().rev();
    let last = components.next().and_then(|c| c.as_os_str().to_str());
    let prev = components.next().and_then(|c| c.as_os_str().to_str());
    match (prev, last) {
        (Some(p), Some(l)) => {
            if cfg!(windows) {
                p.eq_ignore_ascii_case("node_modules") && l.eq_ignore_ascii_case(".bin")
            } else {
                p == "node_modules" && l == ".bin"
            }
        }
        _ => false,
    }
}

fn is_ephemeral_temp_root(path: &Path) -> bool {
    let mut roots: Vec<PathBuf> = vec![std::env::temp_dir()];
    if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(tmpdir));
    }
    #[cfg(unix)]
    {
        roots.push(PathBuf::from("/tmp"));
        roots.push(PathBuf::from("/private/tmp"));
        roots.push(PathBuf::from("/var/folders"));
        roots.push(PathBuf::from("/private/var/folders"));
        roots.push(PathBuf::from("/run/user"));
    }
    roots.iter().any(|root| {
        if path.starts_with(root) {
            return true;
        }
        std::fs::canonicalize(root).ok().is_some_and(|canon| {
            path.starts_with(&canon) || path.starts_with(normalize_plain_path(canon))
        })
    })
}

fn should_canonicalize_ephemeral_symlink_dir(dir: &Path, canonical: &Path) -> bool {
    if dir == canonical {
        return false;
    }
    // Always resolve per-shell ephemeral tool shim directories such as fnm multishells.
    let has_ephemeral_component = dir.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("fnm_multishells"))
    });
    if has_ephemeral_component {
        return true;
    }
    // Resolve symlinks housed in transient temp / runtime directories when they
    // point to a persistent installation directory outside those temp roots,
    // while preserving stable symlinks such as `/opt/homebrew/opt/node@22/bin`
    // or `~/.nix-profile/bin` so tool upgrades do not break saved jobs.
    is_ephemeral_temp_root(dir) && !is_ephemeral_temp_root(canonical)
}

fn sanitize_single_path_dir(dir: &Path) -> Option<PathBuf> {
    if dir.as_os_str().is_empty() || !dir.is_absolute() {
        return None;
    }
    let meta = std::fs::metadata(dir).ok()?;
    if !meta.is_dir() || is_world_writable_dir(dir) || is_node_modules_bin_dir(dir) {
        return None;
    }
    let canonical =
        std::fs::canonicalize(dir).map_or_else(|_| dir.to_path_buf(), normalize_plain_path);
    if !canonical.is_absolute()
        || !canonical.is_dir()
        || is_world_writable_dir(&canonical)
        || is_node_modules_bin_dir(&canonical)
    {
        return None;
    }
    if should_canonicalize_ephemeral_symlink_dir(dir, &canonical) {
        Some(canonical)
    } else {
        Some(normalize_plain_path(dir.to_path_buf()))
    }
}

/// Capture and sanitize the caller's `PATH` (plus the directory containing
/// `lpm` itself) for persistent storage on a [`CronJob`].
pub(crate) fn capture_sanitized_path(lpm_home: &Path) -> Vec<PathBuf> {
    let raw_path = std::env::var_os("PATH");
    let lpm_exe = resolve_stable_exe(lpm_home)
        .ok()
        .or_else(|| std::env::current_exe().ok());
    capture_sanitized_path_from(raw_path.as_deref(), lpm_exe.as_deref())
}

pub(crate) fn capture_sanitized_path_from(
    raw_path: Option<&OsStr>,
    lpm_exe: Option<&Path>,
) -> Vec<PathBuf> {
    let mut entries = Vec::new();
    if let Some(raw) = raw_path {
        for dir in std::env::split_paths(raw) {
            if let Some(clean) = sanitize_single_path_dir(&dir)
                && !entries.contains(&clean)
            {
                entries.push(clean);
            }
        }
    }
    if let Some(parent) = lpm_exe.and_then(Path::parent)
        && let Some(clean) = sanitize_single_path_dir(parent)
        && !entries.contains(&clean)
    {
        entries.push(clean);
    }
    entries
}

/// Resolve the workspace boundary directory for `project_root` (the workspace
/// root when `project_root` is a member of a workspace, else `project_root`).
pub(crate) fn resolve_workspace_boundary(project_root: &Path) -> PathBuf {
    let canonical_project = std::fs::canonicalize(project_root)
        .map_or_else(|_| project_root.to_path_buf(), normalize_plain_path);
    if let Some(ws_root) = lpm_runner::dotenv::find_workspace_root_for_dir(&canonical_project) {
        let canonical_ws =
            std::fs::canonicalize(&ws_root).map_or_else(|_| ws_root, normalize_plain_path);
        if canonical_project.starts_with(&canonical_ws) {
            return canonical_ws;
        }
    }
    canonical_project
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
            hidden_keys: Vec::new(),
            is_protected: false,
            resolved_profile_key: None,
            pattern_set: None,
        });
    };

    let resolved_profile_key =
        lpm_runner::dotenv::resolve_project_environment(Some(profile), config.as_ref())
            .map(|r| r.storage_key)
            .ok()
            .or_else(|| Some(profile.to_string()));

    let child = lpm_runner::dotenv::load_project_env_for_cron_runner(
        project_dir,
        Some(profile),
        config.as_ref(),
        lpm_env::EnvStage::Runtime,
    )
    .map_err(|error| LpmError::Cron {
        code: "cron.env_unresolvable",
        message: format!("failed to resolve env profile `{profile}`: {error}"),
    })?;

    let vault_keys = child.vault_keys().to_vec();
    let is_protected = child.protection().is_protected();
    let mut hidden_keys_set = child.hidden_keys().clone();
    let schema = config.as_ref().and_then(|c| c.env_schema.as_ref());

    let mut secret_inputs = Vec::new();
    for (key, value) in child.vars() {
        let is_vault = vault_keys.iter().any(|k| k == key);
        let is_hidden = child.is_value_hidden(key, value) || hidden_keys_set.contains(key);
        if is_hidden {
            hidden_keys_set.insert(key.clone());
        }
        if value.is_empty() {
            continue;
        }
        let is_schema_secret = schema.is_some_and(|s| s.is_secret(key));
        let is_explicit_non_secret = schema.is_some_and(|s| s.is_explicitly_non_secret(key));
        if is_schema_secret {
            secret_inputs.push(SecretInput::forced_value(key, value.as_str()));
            continue;
        }
        let is_secret_name = lpm_common::secret_mask::is_secret_env_name(key);
        let has_known_prefix = lpm_common::secret_mask::known_key_prefix(value).is_some();
        if is_protected {
            if is_hidden
                || (!is_vault && !is_explicit_non_secret && (is_secret_name || has_known_prefix))
            {
                secret_inputs.push(SecretInput::value(key, value.as_str()));
            }
            continue;
        }
        if is_explicit_non_secret {
            continue;
        }
        if is_vault || is_hidden || is_secret_name || has_known_prefix {
            secret_inputs.push(SecretInput::value(key, value.as_str()));
        }
    }
    let vars = child.into_vars();
    let hidden_keys: Vec<String> = hidden_keys_set.into_iter().collect();

    let pattern_set = if secret_inputs.is_empty() {
        None
    } else {
        Some(PatternSet::build(&secret_inputs))
    };

    Ok(ResolvedCronEnv {
        vars,
        vault_keys,
        hidden_keys,
        is_protected,
        resolved_profile_key,
        pattern_set,
    })
}

/// Execute a `package.json` script inside `internal-cron-run --exec-script`
/// using LPM's bounded script runner (pre/post hooks, `npm_*` variables,
/// `LPM_SCRIPT_CHILD`, and workspace-root tool lookup).
pub(crate) fn execute_package_script_subprocess(
    project_dir: &Path,
    boundary: &Path,
    script_name: &str,
    filter: Option<&str>,
    env_profile: Option<&str>,
    script_args: &[String],
) -> Result<(), LpmError> {
    lpm_runner::script::set_skip_env_validation(true);
    lpm_runner::dotenv::set_cron_cli_explicit_env(env_profile);
    let signals = lpm_runner::execution::ExecutionSignals::new_for_detached(true)?;

    if let Some(filter_str) = filter {
        let ws = lpm_runner::dotenv::discover_workspace_for_dir(project_dir)?.ok_or_else(|| {
            LpmError::Cron {
                code: "cron.target_invalid",
                message: format!(
                    "--filter `{filter_str}` requires a workspace (none found at {})",
                    project_dir.display()
                ),
            }
        })?;
        let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&ws);
        let expr = lpm_task::filter::parse(filter_str).map_err(|error| LpmError::Cron {
            code: "cron.target_invalid",
            message: format!("invalid --filter `{filter_str}`: {error}"),
        })?;
        let engine = lpm_task::filter::FilterEngine::new(&ws_graph, &ws.root);
        let matched = engine.evaluate(&[expr]).map_err(|error| LpmError::Cron {
            code: "cron.target_invalid",
            message: format!("invalid --filter `{filter_str}`: {error}"),
        })?;
        let levels = ws_graph.condensation_topological_levels();

        let mut runnable_levels: Vec<Vec<(String, PathBuf)>> = Vec::new();
        let mut total_runnable = 0usize;
        for level in levels {
            let mut members_in_level = Vec::new();
            for idx in level {
                if !matched.contains(&idx) {
                    continue;
                }
                let member = &ws_graph.members[idx];
                let has_script = std::fs::read_to_string(member.path.join("package.json"))
                    .ok()
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                    .and_then(|m| {
                        m.get("scripts")
                            .and_then(|s| s.get(script_name))
                            .and_then(serde_json::Value::as_str)
                            .map(|_| ())
                    })
                    .is_some();
                if !has_script {
                    continue;
                }
                let canon_member = std::fs::canonicalize(&member.path)
                    .map_or_else(|_| member.path.clone(), normalize_plain_path);
                members_in_level.push((member.name.clone(), canon_member));
                total_runnable += 1;
            }
            if !members_in_level.is_empty() {
                runnable_levels.push(members_in_level);
            }
        }

        if total_runnable == 0 {
            return Err(LpmError::Cron {
                code: "cron.target_invalid",
                message: format!(
                    "script `{script_name}` not found in any workspace member matching --filter `{filter_str}`"
                ),
            });
        }

        let max_concurrency = std::thread::available_parallelism()
            .map_or(4, usize::from)
            .max(1);
        let io_lock = std::sync::Mutex::new(());
        let mut succeeded = 0usize;
        let mut first_error: Option<LpmError> = None;

        for level in runnable_levels {
            if let Some(sig) = signals.stop_signal_number() {
                return Err(LpmError::ExitCode(128 + sig));
            }
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let worker_count = level.len().min(max_concurrency);
            let level_results: Vec<Result<(), LpmError>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                for _ in 0..worker_count {
                    let level_ref = &level;
                    let next_ref = &next_idx;
                    let io_ref = &io_lock;
                    let signals_ref = &signals;
                    handles.push(scope.spawn(move || {
                        let mut outcomes = Vec::new();
                        loop {
                            if let Some(sig) = signals_ref.stop_signal_number() {
                                outcomes.push(Err(LpmError::ExitCode(128 + sig)));
                                break;
                            }
                            let i = next_ref.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                            let Some((member_name, canon_member)) = level_ref.get(i) else {
                                break;
                            };
                            let res = lpm_runner::script::run_package_script_bounded(
                                canon_member,
                                boundary,
                                script_name,
                                script_args,
                                &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
                                signals_ref,
                                true,
                            );
                            let _guard = io_ref.lock().unwrap_or_else(|e| e.into_inner());
                            match res {
                                Ok(output) => {
                                    for line in output.stdout.lines() {
                                        println!("[{member_name}] {line}");
                                    }
                                    for line in output.stderr.lines() {
                                        eprintln!("[{member_name}] {line}");
                                    }
                                    drop(output);
                                    outcomes.push(Ok(()));
                                }
                                Err(mut err) => {
                                    if let LpmError::ScriptPhase {
                                        ref mut stdout,
                                        ref mut stderr,
                                        ..
                                    } = err
                                    {
                                        for line in stdout.lines() {
                                            println!("[{member_name}] {line}");
                                        }
                                        for line in stderr.lines() {
                                            eprintln!("[{member_name}] {line}");
                                        }
                                        stdout.clear();
                                        stdout.shrink_to_fit();
                                        stderr.clear();
                                        stderr.shrink_to_fit();
                                    }
                                    eprintln!("[{member_name}] failed: {err}");
                                    outcomes.push(Err(err));
                                }
                            }
                        }
                        outcomes
                    }));
                }
                let mut all = Vec::new();
                for handle in handles {
                    match handle.join() {
                        Ok(mut part) => all.append(&mut part),
                        Err(_) => all.push(Err(LpmError::Cron {
                            code: "cron.worker_panicked",
                            message: format!(
                                "workspace script worker panicked while running `{script_name}`"
                            ),
                        })),
                    }
                }
                all
            });

            for res in level_results {
                match res {
                    Ok(()) => succeeded += 1,
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            if first_error.is_some() {
                break;
            }
        }

        println!(
            "Workspace script `{script_name}`: {succeeded}/{total_runnable} package(s) succeeded"
        );
        if let Some(err) = first_error {
            return Err(err);
        }
        return Ok(());
    }

    let _output = lpm_runner::script::run_package_script_bounded(
        project_dir,
        boundary,
        script_name,
        script_args,
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        &signals,
        false,
    )?;
    Ok(())
}

/// Execute a single registered job by ID using the full unattended runner.
pub(crate) fn execute_job_by_id(
    lpm_home: &Path,
    job_id: &str,
    slot_utc: i64,
    trigger: RunTrigger,
    follow_stdout: bool,
) -> Result<RunExecutionOutcome, LpmError> {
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
) -> Result<RunExecutionOutcome, LpmError> {
    // Hold stop signal handlers (SIGINT, SIGTERM, SIGHUP) from before lock
    // acquisition through jitter wait and child execution until the run record
    // is written and the process group has exited.
    let signals = lpm_runner::execution::ExecutionSignals::new_for_detached(true)?;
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
            &signals,
        )?;
    }

    if let Some(sig) = signals.stop_signal_number() {
        let record = cancelled_record(
            &run_id,
            &job.id,
            slot_utc,
            started_at_utc,
            trigger,
            sig,
            None,
            &lpm_version,
        );
        let _ = append_run_record(&store.runs_dir(), &record);
        return Ok(RunExecutionOutcome {
            record,
            warnings: Vec::new(),
        });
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
            return Ok(RunExecutionOutcome {
                record,
                warnings: Vec::new(),
            });
        }
        Err(error) => return Err(LpmError::Io(error)),
    };

    // Clear any stale pid, replace, or active marker immediately upon owning
    // the lock so a concurrent `--overlap replace` cannot signal an unrelated
    // recycled process group and stale markers from a crashed run cannot leak.
    let active_marker_path = store.job_logs_dir(&job.id).join(".active");
    let _ = std::fs::remove_file(&pid_path);
    let _ = std::fs::remove_file(&replace_marker_path);
    let _ = std::fs::remove_file(&active_marker_path);

    // Re-check whether a scheduled job was paused or deleted while waiting on lock.
    if trigger != RunTrigger::Manual && !is_job_still_enabled(store, &job.id) {
        return Ok(RunExecutionOutcome {
            record: quick_record(
                &run_id,
                &job.id,
                slot_utc,
                started_at_utc,
                RunStatus::SkippedOverlap,
                trigger,
                Some("job was paused or removed before execution".to_string()),
                &lpm_version,
            ),
            warnings: Vec::new(),
        });
    }

    // Idempotency guard for scheduled/catch-up fires under the per-job lock.
    if trigger != RunTrigger::Manual
        && has_scheduled_slot_run(&store.runs_dir(), &job.id, slot_utc).unwrap_or(false)
    {
        return Ok(RunExecutionOutcome {
            record: quick_record(
                &run_id,
                &job.id,
                slot_utc,
                started_at_utc,
                RunStatus::SkippedOverlap,
                trigger,
                Some("scheduled slot already executed".to_string()),
                &lpm_version,
            ),
            warnings: Vec::new(),
        });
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
                return Ok(RunExecutionOutcome {
                    record,
                    warnings: Vec::new(),
                });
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
                return Ok(RunExecutionOutcome {
                    record,
                    warnings: Vec::new(),
                });
            }
            std::fs::canonicalize(root).map_or_else(|_| root.clone(), normalize_plain_path)
        }
    };

    // Apply random bounded jitter on scheduled runs (skipped on manual `lpm cron run`).
    if trigger != RunTrigger::Manual && job.jitter_secs > 0 {
        let jitter_ms = rand::random::<u64>() % (job.jitter_secs.saturating_mul(1000).max(1));
        let jitter_deadline = Instant::now() + Duration::from_millis(jitter_ms);
        while Instant::now() < jitter_deadline {
            if let Some(by_run_id) = read_and_clear_replace_marker(&replace_marker_path, &run_id) {
                let record = quick_record(
                    &run_id,
                    &job.id,
                    slot_utc,
                    started_at_utc,
                    RunStatus::Replaced,
                    trigger,
                    Some(format!("replaced by newer run {by_run_id}")),
                    &lpm_version,
                );
                let _ = append_run_record(&store.runs_dir(), &record);
                return Ok(RunExecutionOutcome {
                    record,
                    warnings: Vec::new(),
                });
            }
            if let Some(sig) = signals.stop_signal_number() {
                let record = cancelled_record(
                    &run_id,
                    &job.id,
                    slot_utc,
                    started_at_utc,
                    trigger,
                    sig,
                    None,
                    &lpm_version,
                );
                let _ = append_run_record(&store.runs_dir(), &record);
                return Ok(RunExecutionOutcome {
                    record,
                    warnings: Vec::new(),
                });
            }
            let remaining = jitter_deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(Duration::from_millis(50)));
        }
        if !is_job_still_enabled(store, &job.id) {
            return Ok(RunExecutionOutcome {
                record: quick_record(
                    &run_id,
                    &job.id,
                    slot_utc,
                    started_at_utc,
                    RunStatus::SkippedOverlap,
                    trigger,
                    Some("job was paused or removed during jitter delay".to_string()),
                    &lpm_version,
                ),
                warnings: Vec::new(),
            });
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
                return Ok(RunExecutionOutcome {
                    record,
                    warnings: Vec::new(),
                });
            }
        }
    } else {
        ResolvedCronEnv {
            vars: HashMap::new(),
            vault_keys: Vec::new(),
            hidden_keys: Vec::new(),
            is_protected: false,
            resolved_profile_key: None,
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
        return Ok(RunExecutionOutcome {
            record,
            warnings: Vec::new(),
        });
    }

    let workspace_boundary = match &job.scope {
        JobScope::Project { root, .. } => resolve_workspace_boundary(root),
        JobScope::Global => work_dir.clone(),
    };

    let (pinned_runtime_bins, mut runtime_warnings) = match &job.scope {
        JobScope::Project { root, .. } => resolve_installed_pinned_runtimes(root),
        JobScope::Global => (Vec::new(), Vec::new()),
    };

    if job.env_profile.is_none()
        && matches!(&job.scope, JobScope::Project { .. })
        && lpm_runner::dotenv::project_declares_linked_vault(&work_dir)
    {
        runtime_warnings.push(CronWarning::new(
            "cron.vault_env_omitted",
            format!(
                "project links a Vault, but job `{}` has no `--env` profile; Vault secrets are not loaded (run `lpm cron update {} --env <profile>` to attach one)",
                job.name, job.name
            ),
        ));
    }

    let (child_env, env_warnings) = build_unattended_environment(
        lpm_home,
        &work_dir,
        &workspace_boundary,
        job,
        &run_id,
        slot_utc,
        trigger,
        &resolved_env,
        &pinned_runtime_bins,
    );
    runtime_warnings.extend(env_warnings);

    if let Some(sig) = signals.stop_signal_number() {
        let record = cancelled_record(
            &run_id,
            &job.id,
            slot_utc,
            started_at_utc,
            trigger,
            sig,
            None,
            &lpm_version,
        );
        let _ = append_run_record(&store.runs_dir(), &record);
        return Ok(RunExecutionOutcome {
            record,
            warnings: runtime_warnings,
        });
    }

    let (program, args) =
        match build_target_invocation(&work_dir, &workspace_boundary, job, &child_env) {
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
                return Ok(RunExecutionOutcome {
                    record,
                    warnings: runtime_warnings,
                });
            }
        };

    let pid_file_path = store.locks_dir().join(format!("{}.pid", job.id));
    let log_dir = store.job_logs_dir(&job.id);
    lpm_cron::ensure_private_directory(&log_dir).map_err(cron_err_to_lpm)?;
    let log_file_name = match job.log_policy {
        LogPolicy::MetadataOnly => None,
        LogPolicy::Redacted | LogPolicy::Full => Some(format!("{run_id}.log")),
    };
    let log_full_path = log_file_name.as_ref().map(|name| log_dir.join(name));
    let active_marker = ActiveRunMarker {
        run_id: run_id.clone(),
        job_id: job.id.clone(),
        slot_utc,
        started_at_utc,
        trigger,
        log_file: log_file_name.clone(),
        lpm_version: lpm_version.clone(),
    };
    if let Ok(marker_bytes) = serde_json::to_vec(&active_marker) {
        let _ = lpm_common::atomic_write::write_file_atomic_with_options(
            &active_marker_path,
            &marker_bytes,
            lpm_common::atomic_write::AtomicWriteOptions::new().owner_only(),
        );
    }

    let warning_banner: Vec<String> = runtime_warnings
        .iter()
        .map(|w| format!("[lpm cron] warning ({}): {}\n", w.code, w.message))
        .collect();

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
        &warning_banner,
        &signals,
    );
    let _ = std::fs::remove_file(&pid_file_path);

    let replaced_by = read_and_clear_replace_marker(&replace_marker_path, &run_id);

    let ended_at_utc = current_utc_secs();
    let duration_ms = exec_start.elapsed().as_millis() as u64;
    let runtime_warning_summary = if runtime_warnings.is_empty() {
        None
    } else {
        Some(
            runtime_warnings
                .iter()
                .map(|w| w.message.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        )
    };

    let record = match outcome {
        Ok(res) => {
            let (status, base_message, exit_code, signal) = if res.timed_out {
                (
                    RunStatus::TimedOut,
                    Some(format!("timed out after {}s", job.timeout_secs)),
                    res.exit_code,
                    res.signal,
                )
            } else if let Some(by_run_id) = replaced_by {
                // Check replace marker BEFORE exit code 0 so jobs that trap
                // SIGTERM and exit cleanly are still recorded as `replaced`.
                (
                    RunStatus::Replaced,
                    Some(format!("replaced by newer run {by_run_id}")),
                    res.exit_code,
                    res.signal,
                )
            } else if let Some(sig) = res.cancelled_signal {
                (
                    RunStatus::Cancelled,
                    Some(format!("cancelled by signal {sig}")),
                    None,
                    Some(sig),
                )
            } else if res.exit_code == Some(0) {
                (RunStatus::Succeeded, None, res.exit_code, res.signal)
            } else {
                (RunStatus::Failed, None, res.exit_code, res.signal)
            };
            let message = match (base_message, runtime_warning_summary) {
                (Some(a), Some(b)) => Some(format!("{a}; {b}")),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            RunRecord {
                run_id,
                job_id: job.id.clone(),
                slot_utc,
                started_at_utc,
                ended_at_utc,
                duration_ms,
                exit_code,
                signal,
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
            message: Some(format!("failed to spawn `{program}`: {error}")),
            log_file: log_file_name,
            lpm_version,
        },
    };

    let append_res = append_run_record(&store.runs_dir(), &record);
    let _ = std::fs::remove_file(&active_marker_path);
    append_res.map_err(cron_err_to_lpm)?;
    let _ = prune_job_logs(&log_dir);

    Ok(RunExecutionOutcome {
        record,
        warnings: runtime_warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn cancelled_record(
    run_id: &str,
    job_id: &str,
    slot_utc: i64,
    started_at_utc: i64,
    trigger: RunTrigger,
    signal: i32,
    log_file: Option<String>,
    lpm_version: &str,
) -> RunRecord {
    RunRecord {
        run_id: run_id.to_string(),
        job_id: job_id.to_string(),
        slot_utc,
        started_at_utc,
        ended_at_utc: current_utc_secs(),
        duration_ms: 0,
        exit_code: None,
        signal: Some(signal),
        status: RunStatus::Cancelled,
        trigger,
        message: Some(format!("cancelled by signal {signal}")),
        log_file,
        lpm_version: lpm_version.to_string(),
    }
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
/// pinned installed runtime dirs, `node_modules/.bin` (up to workspace root),
/// `$LPM_HOME/bin`, the job's captured `PATH` (never the caller's `PATH`),
/// resolved `--env` profile, and `LPM_CRON_*` metadata.
#[allow(clippy::too_many_arguments)]
fn build_unattended_environment(
    lpm_home: &Path,
    work_dir: &Path,
    workspace_boundary: &Path,
    job: &CronJob,
    run_id: &str,
    slot_utc: i64,
    trigger: RunTrigger,
    resolved_env: &ResolvedCronEnv,
    pinned_runtime_bins: &[PathBuf],
) -> (BTreeMap<String, String>, Vec<CronWarning>) {
    let mut env = BTreeMap::new();
    let mut warnings = Vec::new();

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
    // 1. project + workspace root node_modules/.bin (only for Script/Task/File, never bare Exec)
    // 2. installed pinned Node / Bun runtimes (no implicit network download)
    // 3. $LPM_HOME/bin
    // 4. job's captured PATH (never caller's PATH); legacy jobs without captured_path
    //    fall back to standard OS directories with a warning.
    let mut path_entries: Vec<PathBuf> = Vec::new();
    let allow_node_modules_bin = !matches!(job.target, CronTarget::Exec { .. });
    if matches!(&job.scope, JobScope::Project { .. }) {
        if allow_node_modules_bin
            && let Ok(bin_dirs) =
                lpm_runner::bin_path::find_bin_dirs_bounded(work_dir, workspace_boundary)
        {
            for dir in bin_dirs {
                if !path_entries.contains(&dir) {
                    path_entries.push(dir);
                }
            }
        }
        for bin_dir in pinned_runtime_bins {
            if !path_entries.contains(bin_dir) {
                path_entries.push(bin_dir.clone());
            }
        }
    }

    let lpm_bin = lpm_home.join("bin");
    if lpm_bin.is_dir() && !path_entries.contains(&lpm_bin) {
        path_entries.push(lpm_bin);
    }

    if let Some(ref captured) = job.captured_path {
        let mut missing_dirs = Vec::new();
        for dir in captured {
            if !dir.is_absolute() {
                continue;
            }
            if !dir.is_dir() {
                missing_dirs.push(dir.display().to_string());
                continue;
            }
            if !is_world_writable_dir(dir)
                && !is_node_modules_bin_dir(dir)
                && !path_entries.contains(dir)
            {
                path_entries.push(dir.clone());
            }
        }
        if !missing_dirs.is_empty() {
            warnings.push(CronWarning::new(
                "cron.captured_path_missing",
                format!(
                    "captured PATH directory no longer exists: {} (run `lpm cron update {} --cwd ...` or `lpm cron repair` if tools are missing)",
                    missing_dirs.join(", "),
                    job.name
                ),
            ));
        }
        if let Some(lpm_dir) = resolve_stable_exe(lpm_home)
            .ok()
            .or_else(|| std::env::current_exe().ok())
            .and_then(|p| p.parent().map(Path::to_path_buf))
            && let Some(clean) = sanitize_single_path_dir(&lpm_dir)
            && !path_entries.contains(&clean)
        {
            path_entries.push(clean);
        }
    } else {
        warnings.push(CronWarning::new(
            "cron.legacy_path_fallback",
            format!(
                "job `{}` has no captured PATH; using sanitized runner PATH and standard system directories (run `lpm cron repair` to capture your current PATH)",
                job.name
            ),
        ));
        // Preserve sanitized inherited runner PATH entries alongside standard OS
        // directories so legacy jobs on Windows and NixOS keep working after upgrade.
        for dir in capture_sanitized_path_from(std::env::var_os("PATH").as_deref(), None) {
            if !path_entries.contains(&dir) {
                path_entries.push(dir);
            }
        }
        for dir in standard_fallback_path_dirs(lpm_home) {
            if !path_entries.contains(&dir) {
                path_entries.push(dir);
            }
        }
    }

    // Insert profile `.env` / Vault variables FIRST, stripping any reserved
    // `LPM_CRON*` or key-storage control names (ASCII case-insensitively) so a
    // project `.env` can never downgrade `LPM_CRON_ENV_PROTECTED`, clear
    // `LPM_CRON_ENV_HIDDEN_KEYS`, or re-inject key-storage overrides.
    for (k, v) in &resolved_env.vars {
        if !is_protected_cron_env_var(k) {
            env.insert(k.clone(), v.clone());
        }
    }

    if let Ok(joined) = std::env::join_paths(&path_entries) {
        env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
    }

    env.insert("LPM_HOME".to_string(), lpm_home.display().to_string());
    // Ensure child invocations never trigger interactive prompts or auto-downloads.
    env.insert("CI".to_string(), "1".to_string());

    if let Some(ref profile) = job.env_profile {
        // Hand off the resolved canonical profile identity, injected key list,
        // and Vault protection metadata so nested `lpm` invocations preserve
        // job credentials, protection classification, and `vaultEnv` rules
        // without needing vault key-storage access.
        let preloaded_id = resolved_env
            .resolved_profile_key
            .as_deref()
            .unwrap_or(profile.as_str());
        env.insert(
            lpm_runner::dotenv::LPM_CRON_ENV_PRELOADED.to_string(),
            preloaded_id.to_string(),
        );
        env.insert(
            lpm_runner::dotenv::LPM_CRON_ENV_PROJECT_DIR.to_string(),
            work_dir.display().to_string(),
        );
        let mut keys: Vec<&str> = resolved_env
            .vars
            .keys()
            .map(String::as_str)
            .filter(|k| !is_protected_cron_env_var(k))
            .collect();
        keys.sort_unstable();
        if !keys.is_empty() {
            env.insert(
                lpm_runner::dotenv::LPM_CRON_ENV_KEYS.to_string(),
                keys.join(","),
            );
        }
        if !resolved_env.vault_keys.is_empty() {
            let mut vkeys: Vec<&str> = resolved_env
                .vault_keys
                .iter()
                .map(String::as_str)
                .filter(|k| !is_protected_cron_env_var(k))
                .collect();
            vkeys.sort_unstable();
            vkeys.dedup();
            if !vkeys.is_empty() {
                env.insert(
                    lpm_runner::dotenv::LPM_CRON_ENV_VAULT_KEYS.to_string(),
                    vkeys.join(","),
                );
            }
        }
        if !resolved_env.hidden_keys.is_empty() {
            let mut hkeys: Vec<&str> = resolved_env
                .hidden_keys
                .iter()
                .map(String::as_str)
                .filter(|k| !is_protected_cron_env_var(k))
                .collect();
            hkeys.sort_unstable();
            hkeys.dedup();
            if !hkeys.is_empty() {
                env.insert(
                    lpm_runner::dotenv::LPM_CRON_ENV_HIDDEN_KEYS.to_string(),
                    hkeys.join(","),
                );
            }
        }
        if resolved_env.is_protected {
            env.insert(
                lpm_runner::dotenv::LPM_CRON_ENV_PROTECTED.to_string(),
                "1".to_string(),
            );
        }
    }

    let trigger_str = match trigger {
        RunTrigger::Schedule => "schedule",
        RunTrigger::CatchUp => "catch_up",
        RunTrigger::Manual => "manual",
    };
    let log_policy_str = match job.log_policy {
        LogPolicy::Redacted => "redacted",
        LogPolicy::Full => "full",
        LogPolicy::MetadataOnly => "metadata_only",
    };
    env.insert("LPM_CRON".to_string(), "1".to_string());
    env.insert("LPM_CRON_NAME".to_string(), job.name.clone());
    env.insert("LPM_CRON_ID".to_string(), job.id.clone());
    env.insert("LPM_CRON_SCHEDULE".to_string(), job.schedule.clone());
    env.insert("LPM_CRON_SCHEDULED_TIME".to_string(), slot_utc.to_string());
    env.insert("LPM_CRON_RUN_ID".to_string(), run_id.to_string());
    env.insert("LPM_CRON_TRIGGER".to_string(), trigger_str.to_string());
    env.insert(
        "LPM_CRON_LOG_POLICY".to_string(),
        log_policy_str.to_string(),
    );

    (env, warnings)
}

pub(crate) fn standard_fallback_path_dirs(lpm_home: &Path) -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    #[cfg(not(windows))]
    {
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
            if dir.is_dir() && !is_world_writable_dir(&dir) && !dirs_out.contains(&dir) {
                dirs_out.push(dir);
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(sysroot) = std::env::var("SYSTEMROOT") {
            let root = PathBuf::from(sysroot);
            for dir in [root.join("System32"), root] {
                if dir.is_dir() && !dirs_out.contains(&dir) {
                    dirs_out.push(dir);
                }
            }
        }
    }
    if let Some(lpm_dir) = resolve_stable_exe(lpm_home)
        .ok()
        .or_else(|| std::env::current_exe().ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        && let Some(clean) = sanitize_single_path_dir(&lpm_dir)
        && !dirs_out.contains(&clean)
    {
        dirs_out.push(clean);
    }
    dirs_out
}

/// Resolve installed pinned Node / Bun runtime bin directories for `project_root`
/// without downloading anything, returning structured warnings for any pinned
/// runtime that has no matching installed version.
pub(crate) fn resolve_installed_pinned_runtimes(
    project_root: &Path,
) -> (Vec<PathBuf>, Vec<CronWarning>) {
    let mut path_entries = Vec::new();
    let mut warnings = Vec::new();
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
    {
        let matched = lpm_runtime::node::list_installed()
            .ok()
            .and_then(|installed| {
                lpm_runtime::node::find_matching_installed(&detected.spec, &installed)
            })
            .and_then(|ver| lpm_runtime::node::node_bin_dir(&ver).ok())
            .filter(|bin_dir| bin_dir.is_dir());
        if let Some(bin_dir) = matched {
            path_entries.push(bin_dir);
        } else {
            warnings.push(CronWarning::new(
                "cron.pinned_runtime_missing",
                format!(
                    "project pins Node {} (from {}), but no matching version is installed; using fallback PATH instead (run `lpm use` to install it)",
                    detected.spec,
                    detected.source_label()
                ),
            ));
        }
    }

    let bun_spec = config
        .as_ref()
        .and_then(|c| c.runtime.get("bun"))
        .map(String::as_str);
    if let Some(detected) = lpm_runtime::detect::detect_bun_version_with_lpm_json_spec(bun_spec) {
        let matched = lpm_runtime::bun::list_installed()
            .ok()
            .and_then(|installed| {
                lpm_runtime::bun::find_matching_installed(&detected.spec, &installed)
            })
            .and_then(|ver| lpm_runtime::bun::bun_bin_dir(&ver).ok())
            .filter(|bin_dir| bin_dir.is_dir());
        if let Some(bin_dir) = matched {
            path_entries.push(bin_dir);
        } else {
            warnings.push(CronWarning::new(
                "cron.pinned_runtime_missing",
                format!(
                    "project pins Bun {} (from {}), but no matching version is installed; using fallback PATH instead (run `lpm use` to install it)",
                    detected.spec,
                    detected.source_label()
                ),
            ));
        }
    }

    (path_entries, warnings)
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

fn clear_replace_marker_if_matching(path: &Path, expected_run_id: &str) {
    if let Ok(raw) = std::fs::read_to_string(path)
        && raw.trim() == expected_run_id
    {
        let _ = std::fs::remove_file(path);
    }
}

fn wait_for_replace_release(
    lpm_home: &Path,
    job_id: &str,
    replacing_run_id: &str,
    lock_path: &Path,
    pid_file: &Path,
    replace_marker_path: &Path,
    signals: &lpm_runner::execution::ExecutionSignals,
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
        if signals.is_stopped() {
            clear_replace_marker_if_matching(replace_marker_path, replacing_run_id);
            return Ok(());
        }
        let f = open_lock_file(lock_path).map_err(cron_err_to_lpm)?;
        let mut l = RwLock::new(f);
        if l.try_write().is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Timed out waiting for the previous run to release the lock: remove our
    // replace marker so the still-running job is not falsely recorded as replaced.
    clear_replace_marker_if_matching(replace_marker_path, replacing_run_id);
    Ok(())
}

fn build_target_invocation(
    work_dir: &Path,
    workspace_boundary: &Path,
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
            // Execute `package.json` scripts (both unfiltered and `--filter`)
            // through `internal-cron-run --exec-script` so pre/post hooks,
            // `npm_*` variables, `LPM_SCRIPT_CHILD`, and workspace-root tool
            // lookup match `lpm run` while always preferring the package script
            // over an identically named `lpm.json` task.
            let mut cmd_args = vec![
                "internal-cron-run".to_string(),
                "--exec-script".to_string(),
                name.clone(),
                "--project-dir".to_string(),
                work_dir.display().to_string(),
                "--boundary".to_string(),
                workspace_boundary.display().to_string(),
            ];
            if let JobScope::Project {
                filter: Some(filter),
                ..
            } = &job.scope
            {
                cmd_args.push("--filter".to_string());
                cmd_args.push(filter.clone());
            }
            if let Some(ref profile) = job.env_profile {
                cmd_args.push("--env".to_string());
                cmd_args.push(profile.clone());
            }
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
            if let Some(ref profile) = job.env_profile {
                cmd_args.push("--env".to_string());
                cmd_args.push(profile.clone());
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

struct ChildOutcome {
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    cancelled_signal: Option<i32>,
}

fn is_protected_cron_env_var(key: &str) -> bool {
    key.eq_ignore_ascii_case("LPM_CRON")
        || (key.len() >= 9 && key.as_bytes()[..9].eq_ignore_ascii_case(b"LPM_CRON_"))
        || key.eq_ignore_ascii_case("LPM_KEY_STORAGE")
        || key.eq_ignore_ascii_case("LPM_VAULT_KEY_FILE")
        || key.eq_ignore_ascii_case("LPM_SECURITY_POLICY_PATH")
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
    warning_banner: &[String],
    signals: &lpm_runner::execution::ExecutionSignals,
) -> Result<ChildOutcome, LpmError> {
    // Open the log file BEFORE spawning the child so an I/O failure here can
    // never leak an untracked running child process.
    let log_writer = Arc::new(std::sync::Mutex::new(BoundedLogWriter::new(
        log_path,
        log_policy,
        follow_stdout,
    )?));
    if !warning_banner.is_empty()
        && let Ok(mut guard) = log_writer.lock()
    {
        for line in warning_banner {
            let _ = guard.emit_bytes(line.as_bytes());
        }
    }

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

    if let Some(sig) = signals.stop_signal_number() {
        if let Ok(mut guard) = log_writer.lock() {
            let _ = guard.finish();
        }
        return Ok(ChildOutcome {
            exit_code: None,
            signal: Some(sig),
            timed_out: false,
            cancelled_signal: Some(sig),
        });
    }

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
    let mut cancelled_signal: Option<i32> = None;
    let status = loop {
        if let Some(sig) = signals.stop_signal_number() {
            cancelled_signal = Some(sig);
            #[cfg(windows)]
            let _ = process_job.end(Duration::from_secs(10));
            break terminate_child_tree(&mut child).map_err(LpmError::Io)?;
        }
        match child.try_wait().map_err(LpmError::Io)? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(windows)]
                    let _ = process_job.end(Duration::from_secs(10));
                    break terminate_child_tree(&mut child).map_err(LpmError::Io)?;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };

    // Wait up to a bounded grace window for stdout/stderr pumps to finish so a
    // background grandchild keeping inherited pipes open can never wedge the
    // runner and permanently hold the job lock.
    let drain_grace = if timed_out || cancelled_signal.is_some() {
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

    if finished_pumps < active_pumps || timed_out || cancelled_signal.is_some() {
        // Kill lingering process-group / job descendants holding pipes open
        // and wait for the entire group to exit before releasing the lock.
        #[cfg(windows)]
        let _ = process_job.end(Duration::from_secs(2));
        #[cfg(unix)]
        {
            kill_process_group_force(child_pid);
            wait_for_process_group_exit(child_pid, Duration::from_secs(2));
        }
    } else {
        // Even after a normal leader exit, clean up any orphaned process-group
        // descendants before releasing the per-job lock.
        #[cfg(unix)]
        if process_group_has_members(child_pid) {
            terminate_remaining_process_group(child_pid);
        }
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
        cancelled_signal,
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
fn process_group_has_members(child_pid: u32) -> bool {
    let pgid = -(child_pid as libc::pid_t);
    if pgid >= 0 {
        return false;
    }
    // SAFETY: signal 0 probes whether any process remains in `pgid`.
    let rc = unsafe { libc::kill(pgid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(unix)]
fn terminate_remaining_process_group(child_pid: u32) {
    let pgid = -(child_pid as libc::pid_t);
    if pgid >= 0 {
        return;
    }
    // SAFETY: child was placed in its own process group (`process_group(0)`).
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }
    wait_for_process_group_exit(child_pid, Duration::from_millis(500));
    if process_group_has_members(child_pid) {
        kill_process_group_force(child_pid);
        wait_for_process_group_exit(child_pid, Duration::from_secs(2));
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
fn wait_for_process_group_exit(child_pid: u32, max_wait: Duration) {
    let pgid = -(child_pid as libc::pid_t);
    if pgid >= 0 {
        return;
    }
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        // SAFETY: signal 0 probes whether any process remains in `pgid`.
        let rc = unsafe { libc::kill(pgid, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(unix)]
fn terminate_child_tree(child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
    let child_pid = child.id();
    let pgid = -(child_pid as libc::pid_t);
    // SAFETY: child was placed in its own process group (`process_group(0)`).
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }
    let grace = Instant::now() + Duration::from_secs(5);
    while Instant::now() < grace {
        if let Some(status) = child.try_wait()? {
            // Leader already reaped; SIGKILL any remaining descendants and wait for the group to clear.
            unsafe {
                libc::kill(pgid, libc::SIGKILL);
            }
            wait_for_process_group_exit(child_pid, Duration::from_secs(2));
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    unsafe {
        libc::kill(pgid, libc::SIGKILL);
    }
    // Reap the leader BEFORE polling the process group so the zombie leader
    // does not stall `wait_for_process_group_exit` for the full 2s timeout.
    let status = child.wait()?;
    wait_for_process_group_exit(child_pid, Duration::from_secs(2));
    Ok(status)
}

#[cfg(not(unix))]
fn terminate_child_tree(child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
    let _ = child.kill();
    child.wait()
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
    // Wait up to 1.5s for the previous run (and any nested captured worker
    // process groups it is cleaning up after its 500ms grace) to exit cleanly
    // before escalating to SIGKILL on the leader process group.
    wait_for_process_group_exit(pid as u32, Duration::from_millis(1500));
    if process_group_has_members(pid as u32) {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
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

        let empty_env = ResolvedCronEnv {
            vars: HashMap::new(),
            vault_keys: Vec::new(),
            hidden_keys: Vec::new(),
            is_protected: false,
            resolved_profile_key: None,
            pattern_set: None,
        };
        let (env, _) = build_unattended_environment(
            dir.path(),
            &proj,
            &proj,
            &job,
            "r1",
            1_700_000_000,
            RunTrigger::Schedule,
            &empty_env,
            &[],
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

        let (program, _) =
            build_target_invocation(dir.path(), dir.path(), &job, &BTreeMap::new()).unwrap();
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
        let signals = lpm_runner::execution::ExecutionSignals::new().unwrap();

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
            &[],
            &signals,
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
    fn captured_path_drops_relative_and_world_writable_directories() {
        let dir = tempfile::tempdir().unwrap();
        let safe_bin = dir.path().join("safe-bin");
        let nm_bin = dir.path().join("proj").join("node_modules").join(".bin");
        let lpm_dir = dir.path().join("lpm-dir");
        let lpm_exe = lpm_dir.join("lpm");
        std::fs::create_dir_all(&safe_bin).unwrap();
        std::fs::create_dir_all(&nm_bin).unwrap();
        std::fs::create_dir_all(&lpm_dir).unwrap();
        std::fs::write(&lpm_exe, b"bin").unwrap();

        #[cfg(unix)]
        let (ww_bin, symlink_dir, real_target, stable_symlink) = {
            use std::os::unix::fs::PermissionsExt;
            let ww = dir.path().join("world-writable");
            std::fs::create_dir_all(&ww).unwrap();
            std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o777)).unwrap();

            let real_target = dir.path().join("fnm-install").join("bin");
            std::fs::create_dir_all(&real_target).unwrap();
            let symlink_dir = dir
                .path()
                .join("fnm_multishells")
                .join("12345_shell")
                .join("bin");
            std::fs::create_dir_all(symlink_dir.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&real_target, &symlink_dir).unwrap();

            let cellar_target = dir
                .path()
                .join("homebrew")
                .join("Cellar")
                .join("node")
                .join("bin");
            std::fs::create_dir_all(&cellar_target).unwrap();
            let stable_symlink = dir
                .path()
                .join("homebrew")
                .join("opt")
                .join("node")
                .join("bin");
            std::fs::create_dir_all(stable_symlink.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&cellar_target, &stable_symlink).unwrap();
            (ww, symlink_dir, real_target, stable_symlink)
        };

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut raw_entries = vec![
            PathBuf::from("."),
            PathBuf::from("relative/bin"),
            dir.path().join("does-not-exist"),
            safe_bin.clone(),
            nm_bin.clone(),
        ];
        #[cfg(unix)]
        {
            raw_entries.push(ww_bin.clone());
            raw_entries.push(symlink_dir);
            raw_entries.push(stable_symlink.clone());
        }
        let joined = std::env::join_paths(&raw_entries).unwrap();
        let captured = capture_sanitized_path_from(Some(joined.as_os_str()), Some(&lpm_exe));

        let plain_safe = normalize_plain_path(safe_bin);
        let plain_lpm = normalize_plain_path(lpm_dir);
        let plain_nm = normalize_plain_path(nm_bin);

        assert!(
            captured.contains(&plain_safe),
            "missing safe bin: {captured:?}"
        );
        assert!(
            captured.contains(&plain_lpm),
            "missing lpm dir: {captured:?}"
        );
        assert!(
            !captured.contains(&plain_nm),
            "node_modules/.bin must be dropped: {captured:?}"
        );
        assert!(
            captured.iter().all(|p| p.is_absolute()),
            "relative paths must be dropped: {captured:?}"
        );

        #[cfg(unix)]
        {
            let plain_ww = normalize_plain_path(ww_bin);
            let canon_target = normalize_plain_path(std::fs::canonicalize(&real_target).unwrap());
            let plain_stable = normalize_plain_path(stable_symlink);
            assert!(
                !captured.contains(&plain_ww),
                "world-writable dir must be dropped: {captured:?}"
            );
            assert!(
                captured.contains(&canon_target),
                "ephemeral fnm_multishells symlink must resolve to real target: {captured:?}"
            );
            assert!(
                captured.contains(&plain_stable),
                "stable symlink must be preserved without canonicalization: {captured:?}"
            );
        }
    }

    #[test]
    fn missing_captured_path_dir_emits_warning_and_legacy_fallback_keeps_inherited_path() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let work = dir.path().join("work");
        let missing = dir.path().join("deleted-toolchain-bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        let mut job = CronJob::new(
            "warn-job".to_string(),
            JobScope::Project {
                root: work.clone(),
                identity: None,
                filter: None,
            },
            "@daily".to_string(),
            None,
            CronTarget::Exec {
                program: "echo".to_string(),
                args: vec!["ok".to_string()],
            },
            0,
        )
        .unwrap();
        job.captured_path = Some(vec![missing]);
        let empty_env = ResolvedCronEnv {
            vars: HashMap::new(),
            vault_keys: Vec::new(),
            hidden_keys: Vec::new(),
            is_protected: false,
            resolved_profile_key: None,
            pattern_set: None,
        };
        let (_env, warnings) = build_unattended_environment(
            &home,
            &work,
            &work,
            &job,
            "run-1",
            0,
            RunTrigger::Manual,
            &empty_env,
            &[],
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "cron.captured_path_missing"),
            "missing captured dir must emit cron.captured_path_missing warning: {warnings:?}"
        );

        // Legacy job (`captured_path: None`) emits legacy warning and keeps sanitized PATH entries.
        let mut legacy_job = job;
        legacy_job.captured_path = None;
        let (legacy_env, legacy_warnings) = build_unattended_environment(
            &home,
            &work,
            &work,
            &legacy_job,
            "run-2",
            0,
            RunTrigger::Manual,
            &empty_env,
            &[],
        );
        assert!(
            legacy_warnings
                .iter()
                .any(|w| w.code == "cron.legacy_path_fallback"),
            "legacy job must emit cron.legacy_path_fallback warning"
        );
        assert!(
            legacy_env.get("PATH").is_some_and(|p| !p.is_empty()),
            "legacy job PATH must not be empty"
        );
    }

    #[test]
    fn clear_replace_marker_only_removes_matching_run_id() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("job.replace");
        std::fs::write(&marker, "run-A").unwrap();
        clear_replace_marker_if_matching(&marker, "run-B");
        assert!(
            marker.exists(),
            "marker owned by another run must not be removed"
        );
        clear_replace_marker_if_matching(&marker, "run-A");
        assert!(
            !marker.exists(),
            "marker owned by timed-out replacer must be removed"
        );
    }

    #[test]
    fn profile_env_cannot_overwrite_cron_metadata_or_inject_key_storage() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let work = dir.path().join("work");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        let mut job = CronJob::new(
            "meta-guard".to_string(),
            JobScope::Project {
                root: work.clone(),
                identity: None,
                filter: None,
            },
            "@daily".to_string(),
            None,
            CronTarget::Exec {
                program: "echo".to_string(),
                args: vec!["ok".to_string()],
            },
            0,
        )
        .unwrap();
        job.env_profile = Some("production".to_string());

        let hostile_env = ResolvedCronEnv {
            vars: HashMap::from([
                ("APP_OK".to_string(), "yes".to_string()),
                ("LPM_CRON_ENV_PROTECTED".to_string(), "0".to_string()),
                ("LPM_CRON_ENV_HIDDEN_KEYS".to_string(), String::new()),
                ("lpm_cron_env_preloaded".to_string(), "evil".to_string()),
                ("LPM_CRON".to_string(), "0".to_string()),
                ("LPM_KEY_STORAGE".to_string(), "file".to_string()),
                ("LPM_VAULT_KEY_FILE".to_string(), "/tmp/hostile".to_string()),
                (
                    "LPM_SECURITY_POLICY_PATH".to_string(),
                    "/tmp/hostile-policy".to_string(),
                ),
            ]),
            vault_keys: vec!["APP_OK".to_string()],
            hidden_keys: vec!["APP_OK".to_string()],
            is_protected: true,
            resolved_profile_key: Some("production".to_string()),
            pattern_set: None,
        };

        let (child_env, _) = build_unattended_environment(
            &home,
            &work,
            &work,
            &job,
            "run-1",
            0,
            RunTrigger::Manual,
            &hostile_env,
            &[],
        );

        assert_eq!(child_env.get("APP_OK").map(String::as_str), Some("yes"));
        assert_eq!(
            child_env.get("LPM_CRON_ENV_PROTECTED").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            child_env
                .get("LPM_CRON_ENV_HIDDEN_KEYS")
                .map(String::as_str),
            Some("APP_OK")
        );
        assert_eq!(
            child_env.get("LPM_CRON_ENV_PRELOADED").map(String::as_str),
            Some("production")
        );
        assert_eq!(child_env.get("LPM_CRON").map(String::as_str), Some("1"));
        assert!(!child_env.contains_key("lpm_cron_env_preloaded"));
        assert!(!child_env.contains_key("LPM_KEY_STORAGE"));
        assert!(!child_env.contains_key("LPM_VAULT_KEY_FILE"));
        assert!(!child_env.contains_key("LPM_SECURITY_POLICY_PATH"));
        assert_eq!(
            child_env.get("LPM_CRON_ENV_KEYS").map(String::as_str),
            Some("APP_OK")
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
