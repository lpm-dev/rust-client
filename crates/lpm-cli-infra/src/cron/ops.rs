//! User-facing `lpm cron` subcommand implementations.

use super::platform::{
    CronWarning, cron_err_to_lpm, inspect_os_dispatcher, macos_tcc_protected_folder,
    resolve_stable_exe, sync_os_dispatcher, sync_os_dispatcher_without_enable,
};
use super::runner::{
    ActiveRunMarker, capture_sanitized_path, execute_job, read_active_run_marker,
    resolve_installed_pinned_runtimes, resolve_unattended_env, resolve_workspace_boundary,
};
use super::tick::current_utc_secs;
use crate::cron_args::{
    CronAddArgs, CronListArgs, CronLogsArgs, CronNextArgs, CronRemoveArgs, CronRepairArgs,
    CronRunArgs, CronSelectorArgs, CronShowArgs, CronUpdateArgs,
};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use lpm_cli_ui::prompt::PromptResultExt as _;
use lpm_cli_ui::{install_ui, output};
use lpm_common::{LpmError, LpmRoot};
use lpm_cron::{
    CronExpr, CronJob, CronStore, CronTarget, JobScope, JobView, ProjectIdentity, RunRecord,
    RunStatus, RunTrigger, build_snapshot, compile_wake_hints, has_duplicate_in_scope,
    next_n_fires, read_recent_runs, resolve_job, resolve_timezone, validate_job_name,
    verify_safe_project_dir,
};
use serde_json::{Value, json};
use std::io::IsTerminal;
use std::path::{Component, Path, PathBuf};

/// Schema version for `lpm cron --json` output envelopes.
pub const CRON_JSON_SCHEMA_VERSION: u32 = 1;

const LPM_SCRIPT_CHILD_ENV: &str = "LPM_SCRIPT_CHILD";
const MAX_TIMEOUT_SECS: u64 = 7 * 86_400;
const MAX_JITTER_SECS: u64 = 86_400;
const MAX_NEXT_COUNT: usize = 1000;

/// Refuse registering or mutating persistent cron jobs from inside a dependency
/// lifecycle script or child script (`LPM_SCRIPT_CHILD`), closing supply-chain
/// persistence vectors.
pub(crate) fn refuse_inside_script_child() -> Result<(), LpmError> {
    if std::env::var_os(LPM_SCRIPT_CHILD_ENV).is_some() {
        return Err(LpmError::Cron {
            code: "cron.refused_in_script",
            message: "refusing to modify scheduled cron jobs from inside a running script (`LPM_SCRIPT_CHILD` is set)".to_string(),
        });
    }
    Ok(())
}

/// Parse human duration strings such as `30s`, `15m`, `1h`, `2d`, or bare seconds.
pub(crate) fn parse_duration_secs(raw: &str) -> Result<u64, LpmError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "duration cannot be empty".to_string(),
        });
    }
    let (digits, mult) = if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600u64)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86400u64)
    } else {
        (s, 1u64)
    };
    let value: u64 = digits.trim().parse().map_err(|_| LpmError::Cron {
        code: "cron.schedule_invalid",
        message: format!("invalid duration `{raw}` (expected e.g. `30s`, `15m`, `1h`)"),
    })?;
    value.checked_mul(mult).ok_or_else(|| LpmError::Cron {
        code: "cron.schedule_invalid",
        message: format!("duration `{raw}` overflows"),
    })
}

fn parse_timeout_secs(raw: &str) -> Result<u64, LpmError> {
    let secs = parse_duration_secs(raw)?;
    if secs == 0 || secs > MAX_TIMEOUT_SECS {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: format!("timeout `{raw}` must be between 1s and 7d ({MAX_TIMEOUT_SECS}s)"),
        });
    }
    Ok(secs)
}

fn parse_jitter_secs(raw: &str) -> Result<u64, LpmError> {
    let secs = parse_duration_secs(raw)?;
    if secs > MAX_JITTER_SECS {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: format!("jitter `{raw}` must be at most 24h ({MAX_JITTER_SECS}s)"),
        });
    }
    Ok(secs)
}

fn normalize_project_path(path: PathBuf) -> PathBuf {
    if let Some(plain) = path.to_str().and_then(lpm_common::plain_drive_path) {
        PathBuf::from(plain)
    } else {
        path
    }
}

fn canonicalize_project_path(path: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(path).map(normalize_project_path)
}

pub(crate) fn detect_current_project() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let mut cur = cwd.as_path();
    loop {
        if cur.join("package.json").is_file() || cur.join("lpm.json").is_file() {
            return Some(canonicalize_project_path(cur).unwrap_or_else(|_| cur.to_path_buf()));
        }
        cur = cur.parent()?;
    }
}

pub(crate) fn cmd_add(args: CronAddArgs, json_output: bool) -> Result<(), LpmError> {
    refuse_inside_script_child()?;

    if args.global && args.cwd.is_some() {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "--cwd cannot be combined with --global".to_string(),
        });
    }
    if args.global && args.filter.is_some() {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "--filter cannot be combined with --global".to_string(),
        });
    }

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();

    let (name, schedule, raw_target) = if args.name.is_none()
        && args.schedule.is_none()
        && !json_output
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
    {
        interactive_add_wizard(&args)?
    } else {
        let name = args.name.clone().ok_or_else(|| LpmError::Cron {
            code: "cron.invalid_name",
            message: "missing job name (usage: `lpm cron add <name> <schedule> --script|--task|--file|--lpm|-- ...`)".to_string(),
        })?;
        let schedule = args.schedule.clone().ok_or_else(|| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "missing cron schedule expression".to_string(),
        })?;
        let target = extract_target(&args)?;
        (name, schedule, target)
    };

    if args.filter.is_some()
        && !matches!(
            raw_target,
            CronTarget::Script { .. } | CronTarget::Task { .. }
        )
    {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "--filter is only supported with --script and --task targets".to_string(),
        });
    }

    validate_job_name(&name).map_err(cron_err_to_lpm)?;
    let parsed_expr = CronExpr::parse(&schedule).map_err(cron_err_to_lpm)?;
    let tz = resolve_timezone(args.tz.as_deref()).map_err(cron_err_to_lpm)?;

    let scope = if args.global {
        JobScope::Global
    } else {
        let dir = match args.cwd.as_ref() {
            Some(p) => canonicalize_project_path(p).map_err(|error| LpmError::Cron {
                code: "cron.project_missing",
                message: format!("invalid --cwd {}: {error}", p.display()),
            })?,
            None => detect_current_project().unwrap_or_else(|| {
                std::env::current_dir()
                    .and_then(|d| canonicalize_project_path(&d))
                    .unwrap_or_else(|_| PathBuf::from("."))
            }),
        };
        let identity = ProjectIdentity::capture(&dir).map_err(cron_err_to_lpm)?;
        JobScope::Project {
            root: dir,
            identity: Some(identity),
            filter: args.filter.clone(),
        }
    };

    let target = resolve_relative_target_paths(raw_target, &scope, args.cwd.as_deref())?;
    let captured_path = capture_sanitized_path(root.root());
    let mut warnings = validate_job_registration(&scope, &target, &captured_path, root.root())?;

    // Dry-resolve --env at registration time; require TTY-only confirmation
    // (no `--yes` bypass) when LPM Vault secrets are attached.
    let mut vault_confirmed = false;
    let mut approved_vault_keys = Vec::new();
    if let Some(ref env_profile) = args.env {
        let env_dir = scope
            .project_root()
            .map(Path::to_path_buf)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| root.root().to_path_buf());
        let resolved = resolve_unattended_env(&env_dir, Some(env_profile))?;
        if !resolved.vault_keys.is_empty() {
            confirm_vault_secret_grant(&name, env_profile, &resolved.vault_keys, json_output)?;
            vault_confirmed = true;
            approved_vault_keys = resolved.vault_keys;
            approved_vault_keys.sort();
            approved_vault_keys.dedup();
        }
    }

    let mut job = CronJob::new(name, scope, schedule, args.tz.clone(), target, now_utc)
        .map_err(cron_err_to_lpm)?;
    job.env_profile = args.env.clone();
    job.captured_path = Some(captured_path);
    job.vault_confirmed = vault_confirmed;
    job.approved_vault_keys = approved_vault_keys;
    if let Some(ref timeout_str) = args.timeout {
        job.timeout_secs = parse_timeout_secs(timeout_str)?;
    }
    job.overlap = args.overlap.into();
    job.catch_up = args.catch_up.into();
    if let Some(ref jitter_str) = args.jitter {
        job.jitter_secs = parse_jitter_secs(jitter_str)?;
    }
    job.log_policy = args.log_policy.into();
    job.enabled = !args.paused;

    let now_ts = Timestamp::from_second(now_utc).unwrap_or(Timestamp::UNIX_EPOCH);
    let preview_fires: Vec<String> = next_n_fires(&parsed_expr, now_ts, &tz, 3)
        .into_iter()
        .map(|z| z.to_string())
        .collect();

    if job.env_profile.is_none()
        && let Some(project_root) = job.scope.project_root()
        && lpm_runner::dotenv::project_declares_linked_vault(project_root)
    {
        warnings.push(CronWarning::new(
            "cron.vault_env_omitted",
            format!(
                "project links a Vault, but job `{}` has no `--env` profile; Vault secrets will not be loaded (pass `--env <profile>` to attach one)",
                job.name
            ),
        ));
    }

    if cfg!(target_os = "macos")
        && let Some(project_root) = job.scope.project_root()
        && let Some(folder) = macos_tcc_protected_folder(project_root)
    {
        warnings.push(CronWarning::new(
            "cron.macos_tcc_protected_folder",
            format!(
                "project is inside macOS protected folder `{folder}`; background LaunchAgents may hit EPERM until folder access is granted"
            ),
        ));
    }

    if args.dry_run {
        if json_output {
            print_json(&json!({
                "schema_version": CRON_JSON_SCHEMA_VERSION,
                "success": true,
                "command": "cron add",
                "dry_run": true,
                "job": job_to_json(&job),
                "schedule_description": parsed_expr.describe(),
                "next_runs": preview_fires,
                "warnings": warnings,
            }))?;
        } else {
            install_ui::done_untrusted(&format!(
                "Dry run: would schedule `{}` ({}) -> {}",
                job.name,
                parsed_expr.describe(),
                job.target.summary()
            ));
            for next in &preview_fires {
                println!("  next: {next}");
            }
            for warn in &warnings {
                output::warn(&warn.message);
            }
        }
        return Ok(());
    }

    let sync = with_cron_ops_lock(&store, || {
        let job_to_insert = job.clone();
        let (_, registry) = store
            .update_registry(now_utc, |reg| {
                if has_duplicate_in_scope(reg, &job_to_insert.scope, &job_to_insert.name) {
                    return Err(lpm_cron::CronError::JobExists {
                        name: job_to_insert.name,
                    });
                }
                reg.jobs.push(job_to_insert);
                Ok(())
            })
            .map_err(cron_err_to_lpm)?;

        if !job.enabled {
            if std::env::var_os("LPM_CRON_SKIP_OS_SYNC").is_some_and(|v| v == "1") {
                return Ok(super::platform::DispatcherSyncOutcome {
                    backend: super::platform::detect_backend_kind(),
                    installed: registry.jobs.iter().any(|j| j.enabled),
                    executable: PathBuf::new(),
                    warnings: Vec::new(),
                });
            }
            let inspection = inspect_os_dispatcher(root.root());
            return Ok(super::platform::DispatcherSyncOutcome {
                backend: inspection.backend,
                installed: inspection.installed,
                executable: inspection.registered_exe.unwrap_or_default(),
                warnings: Vec::new(),
            });
        }

        let local_tz = TimeZone::system();
        let hints = compile_wake_hints(&registry.jobs, &local_tz);
        match sync_os_dispatcher(root.root(), &hints) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                let rollback_id = job.id.clone();
                let _ = store.update_registry(now_utc, |reg| {
                    reg.jobs.retain(|j| j.id != rollback_id);
                    Ok(())
                });
                Err(error)
            }
        }
    })?;
    warnings.extend(sync.warnings);

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron add",
            "dry_run": false,
            "job": job_to_json(&job),
            "schedule_description": parsed_expr.describe(),
            "next_runs": preview_fires,
            "backend": sync.backend.as_str(),
            "dispatcher_installed": sync.installed,
            "warnings": warnings,
        }))?;
    } else {
        install_ui::done_untrusted(&format!(
            "Scheduled `{}` ({}) -> {}",
            job.name,
            parsed_expr.describe(),
            job.target.summary()
        ));
        if let Some(first) = preview_fires.first() {
            println!("  id:       {}", job.id);
            println!("  scope:    {}", job.scope.display_label());
            println!("  next run: {first}");
            println!("  backend:  {}", sync.backend.as_str());
        }
        for warn in &warnings {
            output::warn(&warn.message);
        }
    }

    Ok(())
}

pub(crate) fn cmd_list(args: CronListArgs, json_output: bool) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();
    let current_project = detect_current_project();
    let local_tz = TimeZone::system();

    let snapshot = build_snapshot(&store, current_project.as_deref(), now_utc, &local_tz)
        .map_err(cron_err_to_lpm)?;

    let filtered: Vec<&JobView> = snapshot
        .jobs
        .iter()
        .filter(|view| {
            if args.project {
                view.in_current_project
            } else if args.global {
                view.job.scope.is_global()
            } else {
                true
            }
        })
        .collect();

    if json_output {
        let jobs_json: Vec<Value> = filtered.iter().map(|view| job_view_to_json(view)).collect();
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron list",
            "count": jobs_json.len(),
            "dispatcher_stalled": snapshot.dispatcher_stalled,
            "jobs": jobs_json,
        }))?;
        return Ok(());
    }

    if filtered.is_empty() {
        install_ui::done("No scheduled cron jobs.");
        return Ok(());
    }

    if snapshot.dispatcher_stalled {
        output::warn(
            "OS cron dispatcher has not ticked on schedule. Run `lpm cron repair` or `lpm doctor`.",
        );
    }

    let mut current_header_printed = false;
    let mut other_header_printed = false;

    for view in filtered {
        if view.in_current_project && !current_header_printed {
            println!("Current project:");
            current_header_printed = true;
        } else if !view.in_current_project && !other_header_printed {
            if current_header_printed {
                println!();
            }
            println!("Other projects & global:");
            other_header_printed = true;
        }

        let last = view
            .last_run
            .as_ref()
            .map_or_else(|| "never".to_string(), |r| r.status.as_str().to_string());
        let next = view.next_fire_rfc3339.as_deref().unwrap_or("paused");
        let schedule_col = if view.schedule_description == view.job.schedule {
            view.job.schedule.clone()
        } else {
            format!("{} ({})", view.job.schedule, view.schedule_description)
        };
        println!(
            "  {:<20} {:<15} {:<32} next={}  last={}  [{}]",
            view.job.name,
            view.state.as_str(),
            schedule_col,
            next,
            last,
            view.job.scope.display_label()
        );
    }

    Ok(())
}

pub(crate) fn cmd_show(args: CronShowArgs, json_output: bool) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let registry = store.load_registry().map_err(cron_err_to_lpm)?;
    let current_project = detect_current_project();
    let scope_filter = selector_scope_filter(args.project.as_deref(), args.global);

    let job = resolve_job(
        &registry,
        &args.name,
        scope_filter.as_ref().map(|opt| opt.as_deref()),
        current_project.as_deref(),
    )
    .map_err(cron_err_to_lpm)?;

    let now_utc = current_utc_secs();
    let now_ts = Timestamp::from_second(now_utc).unwrap_or(Timestamp::UNIX_EPOCH);
    let expr = CronExpr::parse(&job.schedule).map_err(cron_err_to_lpm)?;
    let tz = resolve_timezone(job.tz.as_deref()).map_err(cron_err_to_lpm)?;
    let next_runs: Vec<String> = next_n_fires(&expr, now_ts, &tz, 5)
        .into_iter()
        .map(|z| z.to_string())
        .collect();
    let recent_runs =
        read_recent_runs(&store.runs_dir(), &job.id, args.runs).map_err(cron_err_to_lpm)?;

    if json_output {
        let runs_json: Vec<Value> = recent_runs.iter().map(run_record_to_json).collect();
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron show",
            "job": job_to_json(job),
            "schedule_description": expr.describe(),
            "next_runs": next_runs,
            "recent_runs": runs_json,
            "recent_runs_count": runs_json.len(),
        }))?;
        return Ok(());
    }

    println!("Name:        {}", job.name);
    println!("ID:          {}", job.id);
    println!("Enabled:     {}", job.enabled);
    println!("Scope:       {}", job.scope.display_label());
    println!("Schedule:    {} ({})", job.schedule, expr.describe());
    println!(
        "Timezone:    {}",
        job.tz.as_deref().unwrap_or("system local")
    );
    println!("Target:      {}", job.target.summary());
    if let Some(ref env) = job.env_profile {
        println!("Env profile: {env}");
    }
    println!("Timeout:     {}s", job.timeout_secs);
    println!("Jitter:      {}s", job.jitter_secs);
    println!("Overlap:     {:?}", job.overlap);
    println!("Catch-up:    {:?}", job.catch_up);
    println!("Log policy:  {:?}", job.log_policy);
    if !next_runs.is_empty() {
        println!("\nNext runs:");
        for next in &next_runs {
            println!("  {next}");
        }
    }
    if !recent_runs.is_empty() {
        println!("\nRecent runs:");
        for run in recent_runs.iter().rev() {
            let outcome_detail = format_run_exit_detail(run);
            println!(
                "  {}  {:<18}  {}ms{}",
                run.run_id,
                run.status.as_str(),
                run.duration_ms,
                outcome_detail,
            );
        }
    }

    Ok(())
}

pub(crate) fn cmd_update(args: CronUpdateArgs, json_output: bool) -> Result<(), LpmError> {
    refuse_inside_script_child()?;

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();
    let current_project = detect_current_project();
    let scope_filter = selector_scope_filter(args.project.as_deref(), args.global);

    // Pre-validate CLI arguments and perform interactive Vault confirmation
    // before acquiring the ops lock.
    if let Some(ref sched) = args.schedule {
        CronExpr::parse(sched).map_err(cron_err_to_lpm)?;
    }
    if !args.clear_tz
        && let Some(ref tz_name) = args.tz
    {
        resolve_timezone(Some(tz_name)).map_err(cron_err_to_lpm)?;
    }
    let parsed_timeout = args
        .timeout
        .as_deref()
        .map(parse_timeout_secs)
        .transpose()?;
    let parsed_jitter = args.jitter.as_deref().map(parse_jitter_secs).transpose()?;
    let resolved_new_cwd = match args.cwd.as_ref() {
        Some(new_cwd) => {
            let canonical = canonicalize_project_path(new_cwd).map_err(|error| LpmError::Cron {
                code: "cron.project_missing",
                message: format!("invalid --cwd {}: {error}", new_cwd.display()),
            })?;
            let identity = ProjectIdentity::capture(&canonical).map_err(cron_err_to_lpm)?;
            Some((canonical, identity))
        }
        None => None,
    };

    let preview_reg = store.load_registry().map_err(cron_err_to_lpm)?;
    let preview_existing = resolve_job(
        &preview_reg,
        &args.name,
        scope_filter.as_ref().map(|opt| opt.as_deref()),
        current_project.as_deref(),
    )
    .map_err(cron_err_to_lpm)?
    .clone();

    let effective_env_profile = if args.clear_env {
        None
    } else if args.env.is_some() {
        args.env.clone()
    } else {
        preview_existing.env_profile.clone()
    };

    let needs_env_recheck = args.env.is_some() || (resolved_new_cwd.is_some() && !args.clear_env);
    let confirmed_vault: Option<(bool, Vec<String>)> = if args.clear_env {
        Some((false, Vec::new()))
    } else if needs_env_recheck && let Some(ref env_profile) = effective_env_profile {
        let env_dir = resolved_new_cwd
            .as_ref()
            .map(|(p, _)| p.clone())
            .or_else(|| preview_existing.scope.project_root().map(Path::to_path_buf))
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| root.root().to_path_buf());
        let resolved = resolve_unattended_env(&env_dir, Some(env_profile))?;
        if !resolved.vault_keys.is_empty() {
            confirm_vault_secret_grant(
                &preview_existing.name,
                env_profile,
                &resolved.vault_keys,
                json_output,
            )?;
            let mut keys = resolved.vault_keys;
            keys.sort();
            keys.dedup();
            Some((true, keys))
        } else {
            Some((false, Vec::new()))
        }
    } else if resolved_new_cwd.is_some() {
        Some((false, Vec::new()))
    } else {
        None
    };

    let needs_path_capture = resolved_new_cwd.is_some() || preview_existing.captured_path.is_none();
    let fresh_captured_path = needs_path_capture.then(|| capture_sanitized_path(root.root()));
    let apply_patch = |existing: &CronJob| -> CronJob {
        let mut updated = existing.clone();
        let mut schedule_or_tz_changed = false;
        if let Some(ref sched) = args.schedule {
            if updated.schedule != *sched {
                schedule_or_tz_changed = true;
            }
            updated.schedule = sched.clone();
        }
        if args.clear_tz {
            if updated.tz.is_some() {
                schedule_or_tz_changed = true;
            }
            updated.tz = None;
        } else if let Some(ref tz_name) = args.tz {
            if updated.tz.as_deref() != Some(tz_name.as_str()) {
                schedule_or_tz_changed = true;
            }
            updated.tz = Some(tz_name.clone());
        }
        if let Some((ref canonical, ref identity)) = resolved_new_cwd {
            let filter = match &updated.scope {
                JobScope::Project { filter, .. } => filter.clone(),
                JobScope::Global => None,
            };
            updated.scope = JobScope::Project {
                root: canonical.clone(),
                identity: Some(identity.clone()),
                filter,
            };
            updated.id = lpm_cron::derive_job_id(&updated.scope, &updated.name);
        }
        if args.clear_env {
            updated.env_profile = None;
            updated.vault_confirmed = false;
            updated.approved_vault_keys.clear();
        } else {
            if let Some(ref env_profile) = args.env {
                updated.env_profile = Some(env_profile.clone());
            }
            if let Some((confirmed, ref keys)) = confirmed_vault {
                updated.vault_confirmed = confirmed;
                updated.approved_vault_keys = keys.clone();
            }
        }
        if let Some(t) = parsed_timeout {
            updated.timeout_secs = t;
        }
        if let Some(overlap) = args.overlap {
            updated.overlap = overlap.into();
        }
        if let Some(catch_up) = args.catch_up {
            updated.catch_up = catch_up.into();
        }
        if let Some(j) = parsed_jitter {
            updated.jitter_secs = j;
        }
        if let Some(lp) = args.log_policy {
            updated.log_policy = lp.into();
        }
        if let Some(ref captured) = fresh_captured_path {
            updated.captured_path = Some(captured.clone());
        }
        if schedule_or_tz_changed {
            updated.effective_from = now_utc;
        }
        updated.updated_at = now_utc;
        updated
    };

    let preview_updated = apply_patch(&preview_existing);
    let mut warnings = Vec::new();
    if needs_path_capture {
        let effective_path = preview_updated.captured_path.as_deref().unwrap_or(&[]);
        warnings.extend(validate_job_registration(
            &preview_updated.scope,
            &preview_updated.target,
            effective_path,
            root.root(),
        )?);
    }

    if args.dry_run {
        if json_output {
            print_json(&json!({
                "schema_version": CRON_JSON_SCHEMA_VERSION,
                "success": true,
                "command": "cron update",
                "dry_run": true,
                "job": job_to_json(&preview_updated),
                "warnings": warnings,
            }))?;
        } else {
            install_ui::done_untrusted(&format!(
                "Dry run: would update `{}`",
                preview_updated.name
            ));
            for warn in &warnings {
                output::warn(&warn.message);
            }
        }
        return Ok(());
    }

    let (updated, sync_warnings) = with_cron_ops_lock(&store, || {
        let existing_reg = store.load_registry().map_err(cron_err_to_lpm)?;
        let existing = resolve_job(
            &existing_reg,
            &args.name,
            scope_filter.as_ref().map(|opt| opt.as_deref()),
            current_project.as_deref(),
        )
        .map_err(cron_err_to_lpm)?
        .clone();

        let patched = apply_patch(&existing);
        let old_id = existing.id.clone();
        let new_id = patched.id.clone();
        let local_tz = TimeZone::system();
        let old_hints = compile_wake_hints(&existing_reg.jobs, &local_tz);

        let patched_clone = patched.clone();
        let (_, new_reg) = store
            .update_registry(now_utc, |reg| {
                if new_id != old_id
                    && reg.jobs.iter().any(|j| {
                        j.id != old_id
                            && (j.id == new_id
                                || (j.name == patched_clone.name
                                    && j.scope.project_root()
                                        == patched_clone.scope.project_root()))
                    })
                {
                    return Err(lpm_cron::CronError::JobExists {
                        name: patched_clone.name,
                    });
                }
                let slot = reg
                    .jobs
                    .iter_mut()
                    .find(|j| j.id == old_id)
                    .ok_or_else(|| lpm_cron::CronError::JobNotFound {
                        name: args.name.clone(),
                    })?;
                *slot = patched_clone;
                Ok(())
            })
            .map_err(cron_err_to_lpm)?;

        let new_hints = compile_wake_hints(&new_reg.jobs, &local_tz);
        let sync_warnings = if new_hints != old_hints {
            match sync_os_dispatcher_without_enable(root.root(), &new_hints) {
                Ok(outcome) => outcome.warnings,
                Err(error) => {
                    let rollback = existing;
                    let _ = store.update_registry(now_utc, |reg| {
                        if let Some(slot) = reg.jobs.iter_mut().find(|j| j.id == new_id) {
                            *slot = rollback;
                        }
                        Ok(())
                    });
                    return Err(error);
                }
            }
        } else {
            Vec::new()
        };

        if new_id != old_id {
            migrate_job_history_and_logs(&store, &old_id, &new_id);
        }

        Ok((patched, sync_warnings))
    })?;
    warnings.extend(sync_warnings);

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron update",
            "dry_run": false,
            "job": job_to_json(&updated),
            "warnings": warnings,
        }))?;
    } else {
        install_ui::done_untrusted(&format!("Updated cron job `{}`", updated.name));
        for warn in &warnings {
            output::warn(&warn.message);
        }
    }

    Ok(())
}

fn migrate_job_history_and_logs(store: &CronStore, old_id: &str, new_id: &str) {
    let old_runs = store.runs_dir().join(format!("{old_id}.jsonl"));
    let new_runs = store.runs_dir().join(format!("{new_id}.jsonl"));
    if old_runs.exists() && !new_runs.exists() {
        let _ = std::fs::rename(&old_runs, &new_runs);
    }
    let old_logs = store.job_logs_dir(old_id);
    let new_logs = store.job_logs_dir(new_id);
    if old_logs.exists() && !new_logs.exists() {
        let _ = std::fs::rename(&old_logs, &new_logs);
    }
}

pub(crate) fn cmd_set_enabled(
    args: CronSelectorArgs,
    enabled: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    refuse_inside_script_child()?;

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();
    let current_project = detect_current_project();
    let scope_filter = selector_scope_filter(args.project.as_deref(), args.global);

    let (updated_job, warnings) = with_cron_ops_lock(&store, || {
        let existing_reg = store.load_registry().map_err(cron_err_to_lpm)?;
        let local_tz = TimeZone::system();
        let old_hints = compile_wake_hints(&existing_reg.jobs, &local_tz);

        let previous = resolve_job(
            &existing_reg,
            &args.name,
            scope_filter.as_ref().map(|opt| opt.as_deref()),
            current_project.as_deref(),
        )
        .map_err(cron_err_to_lpm)?
        .clone();
        let target_id = previous.id.clone();

        let (updated_job, new_reg) = store
            .update_registry(now_utc, |reg| {
                let slot = reg
                    .jobs
                    .iter_mut()
                    .find(|j| j.id == target_id)
                    .ok_or_else(|| lpm_cron::CronError::JobNotFound {
                        name: args.name.clone(),
                    })?;
                if enabled && !slot.enabled {
                    slot.effective_from = now_utc;
                }
                slot.enabled = enabled;
                slot.updated_at = now_utc;
                Ok(slot.clone())
            })
            .map_err(cron_err_to_lpm)?;

        let new_hints = compile_wake_hints(&new_reg.jobs, &local_tz);
        let needs_sync =
            new_hints != old_hints || (enabled && !inspect_os_dispatcher(root.root()).installed);
        let sync_res = if needs_sync {
            if enabled {
                sync_os_dispatcher(root.root(), &new_hints)
            } else {
                sync_os_dispatcher_without_enable(root.root(), &new_hints)
            }
        } else {
            Ok(super::platform::DispatcherSyncOutcome {
                backend: super::platform::detect_backend_kind(),
                installed: !matches!(new_hints, lpm_cron::WakeHints::Empty),
                executable: PathBuf::new(),
                warnings: Vec::new(),
            })
        };
        let sync_outcome = match sync_res {
            Ok(outcome) => outcome,
            Err(error) => {
                let rollback = previous;
                let _ = store.update_registry(now_utc, |reg| {
                    if let Some(slot) = reg.jobs.iter_mut().find(|j| j.id == target_id) {
                        *slot = rollback;
                    }
                    Ok(())
                });
                return Err(error);
            }
        };

        Ok((updated_job, sync_outcome.warnings))
    })?;

    let command = if enabled { "cron resume" } else { "cron pause" };
    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": command,
            "job": job_to_json(&updated_job),
            "warnings": warnings,
        }))?;
    } else {
        if enabled {
            install_ui::done_untrusted(&format!("Resumed cron job `{}`", updated_job.name));
        } else {
            install_ui::done_untrusted(&format!("Paused cron job `{}`", updated_job.name));
        }
        for warn in &warnings {
            output::warn(&warn.message);
        }
    }

    Ok(())
}

pub(crate) fn cmd_remove(args: CronRemoveArgs, json_output: bool) -> Result<(), LpmError> {
    refuse_inside_script_child()?;

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();
    let current_project = detect_current_project();
    let scope_filter = selector_scope_filter(args.project.as_deref(), args.global);

    // Resolve targets once up front to prompt for bulk confirmation before taking ops lock.
    let preview_reg = store.load_registry().map_err(cron_err_to_lpm)?;
    let mut preview_targets = Vec::new();
    for selector in &args.names {
        let job = resolve_job(
            &preview_reg,
            selector,
            scope_filter.as_ref().map(|opt| opt.as_deref()),
            current_project.as_deref(),
        )
        .map_err(cron_err_to_lpm)?;
        if !preview_targets.iter().any(|t: &CronJob| t.id == job.id) {
            preview_targets.push(job.clone());
        }
    }

    if preview_targets.len() > 1 && !args.yes {
        if json_output || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(LpmError::Cron {
                code: "cron.confirmation_required",
                message: format!(
                    "removing {} cron jobs requires `--yes` in non-interactive mode",
                    preview_targets.len()
                ),
            });
        }
        let confirmed = cliclack::confirm(format!(
            "Remove {} scheduled cron jobs?",
            preview_targets.len()
        ))
        .initial_value(false)
        .interact()
        .map_prompt_err(|error| LpmError::Cron {
            code: "cron.confirmation_required",
            message: format!("confirmation aborted: {error}"),
        })?;
        if !confirmed {
            return Err(LpmError::Cron {
                code: "cron.confirmation_required",
                message: "removal cancelled".to_string(),
            });
        }
    }

    let (targets, warnings) = with_cron_ops_lock(&store, || {
        let existing_reg = store.load_registry().map_err(cron_err_to_lpm)?;
        let local_tz = TimeZone::system();
        let old_hints = compile_wake_hints(&existing_reg.jobs, &local_tz);

        let mut targets = Vec::new();
        for selector in &args.names {
            let job = resolve_job(
                &existing_reg,
                selector,
                scope_filter.as_ref().map(|opt| opt.as_deref()),
                current_project.as_deref(),
            )
            .map_err(cron_err_to_lpm)?;
            if !targets.iter().any(|t: &CronJob| t.id == job.id) {
                targets.push(job.clone());
            }
        }

        let remove_ids: Vec<String> = targets.iter().map(|j| j.id.clone()).collect();
        let (_, new_reg) = store
            .update_registry(now_utc, |reg| {
                reg.jobs.retain(|j| !remove_ids.contains(&j.id));
                Ok(())
            })
            .map_err(cron_err_to_lpm)?;

        let new_hints = compile_wake_hints(&new_reg.jobs, &local_tz);
        let sync_warnings = if new_hints != old_hints {
            match sync_os_dispatcher_without_enable(root.root(), &new_hints) {
                Ok(outcome) => outcome.warnings,
                Err(error) => {
                    let restore = targets.clone();
                    let _ = store.update_registry(now_utc, |reg| {
                        for job in restore {
                            if !reg.jobs.iter().any(|j| j.id == job.id) {
                                reg.jobs.push(job);
                            }
                        }
                        Ok(())
                    });
                    return Err(error);
                }
            }
        } else {
            Vec::new()
        };

        for id in &remove_ids {
            let _ = std::fs::remove_file(store.runs_dir().join(format!("{id}.jsonl")));
            let _ = std::fs::remove_file(store.runs_dir().join(format!("{id}.lock")));
            let _ = std::fs::remove_file(store.locks_dir().join(format!("{id}.replace")));
            let _ = std::fs::remove_dir_all(store.job_logs_dir(id));
            // Only remove the job lock file if no active run currently holds it so
            // an in-progress run's lock inode is never unlinked underneath it.
            let lock_path = store.job_lock_path(id);
            if lock_path.exists()
                && let Ok(lock_file) = lpm_cron::open_lock_file(&lock_path)
            {
                let mut rw = fd_lock::RwLock::new(lock_file);
                if rw.try_write().is_ok() {
                    drop(rw);
                    let _ = std::fs::remove_file(&lock_path);
                }
            }
        }

        Ok((targets, sync_warnings))
    })?;

    if json_output {
        let removed_json: Vec<Value> = targets.iter().map(job_to_json).collect();
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron remove",
            "count": removed_json.len(),
            "removed": removed_json,
            "warnings": warnings,
        }))?;
    } else {
        for job in &targets {
            install_ui::done_untrusted(&format!("Removed cron job `{}` ({})", job.name, job.id));
        }
        for warn in &warnings {
            output::warn(&warn.message);
        }
    }

    Ok(())
}

pub(crate) fn cmd_run(args: CronRunArgs, json_output: bool) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let registry = store.load_registry().map_err(cron_err_to_lpm)?;
    let current_project = detect_current_project();
    let scope_filter = selector_scope_filter(args.project.as_deref(), args.global);

    let job = resolve_job(
        &registry,
        &args.name,
        scope_filter.as_ref().map(|opt| opt.as_deref()),
        current_project.as_deref(),
    )
    .map_err(cron_err_to_lpm)?
    .clone();

    let now_utc = current_utc_secs();
    let follow = args.follow && !json_output;
    let outcome = execute_job(
        &store,
        root.root(),
        &job,
        now_utc,
        RunTrigger::Manual,
        follow,
    )?;
    let record = outcome.record;
    let warnings = outcome.warnings;

    let run_failed = record.status.is_failure()
        || matches!(
            record.status,
            RunStatus::SkippedOverlap
                | RunStatus::SkippedNeedsApproval
                | RunStatus::SkippedProjectMissing
                | RunStatus::Replaced
                | RunStatus::Cancelled
        );

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": !run_failed,
            "command": "cron run",
            "job": job_to_json(&job),
            "run": run_record_to_json(&record),
            "warnings": warnings,
        }))?;
    } else {
        let detail = format_run_exit_detail(&record);
        let summary = format!(
            "Job `{}` finished: {} ({}ms{detail})",
            job.name,
            record.status.as_str(),
            record.duration_ms,
        );
        match record.status {
            RunStatus::Succeeded => install_ui::done_untrusted(&summary),
            RunStatus::SkippedOverlap
            | RunStatus::SkippedProjectMissing
            | RunStatus::SkippedNeedsApproval => install_ui::skipped_untrusted(&summary),
            RunStatus::Replaced | RunStatus::Cancelled => install_ui::warn_untrusted(&summary),
            RunStatus::Failed
            | RunStatus::TimedOut
            | RunStatus::SecretsLocked
            | RunStatus::EnvUnresolvable
            | RunStatus::SpawnFailed => install_ui::failed_untrusted(&summary),
        }
        if let Some(ref msg) = record.message {
            output::warn(msg);
        } else {
            for warn in &warnings {
                output::warn(&warn.message);
            }
        }
    }

    if record.status == RunStatus::Cancelled {
        return Err(LpmError::ExitCode(128 + record.signal.unwrap_or(2)));
    }
    if run_failed {
        return Err(LpmError::ExitCode(record.exit_code.unwrap_or(1)));
    }
    Ok(())
}

pub(crate) fn cmd_logs(args: CronLogsArgs, json_output: bool) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let registry = store.load_registry().map_err(cron_err_to_lpm)?;
    let current_project = detect_current_project();
    let scope_filter = selector_scope_filter(args.project.as_deref(), args.global);

    let job = resolve_job(
        &registry,
        &args.name,
        scope_filter.as_ref().map(|opt| opt.as_deref()),
        current_project.as_deref(),
    )
    .map_err(cron_err_to_lpm)?;

    let lock_path = store.job_lock_path(&job.id);
    let active_marker = if is_job_lock_held(&lock_path) {
        read_active_run_marker(&store.job_logs_dir(&job.id).join(".active"))
    } else {
        None
    };

    let runs = read_recent_runs(&store.runs_dir(), &job.id, lpm_cron::MAX_RUN_HISTORY)
        .map_err(cron_err_to_lpm)?;

    enum SelectedRun<'a> {
        Active(ActiveRunMarker),
        Completed(&'a RunRecord),
        None,
    }

    let selected = match args.run.as_deref() {
        Some(run_id) => {
            if let Some(active) = active_marker.filter(|m| m.run_id == run_id) {
                SelectedRun::Active(active)
            } else if let Some(rec) = runs.iter().find(|r| r.run_id == run_id) {
                SelectedRun::Completed(rec)
            } else {
                return Err(LpmError::Cron {
                    code: "cron.run_not_found",
                    message: format!("run `{run_id}` not found for cron job `{}`", job.name),
                });
            }
        }
        None => {
            if let Some(active) = active_marker {
                SelectedRun::Active(active)
            } else if let Some(rec) = runs.last() {
                SelectedRun::Completed(rec)
            } else {
                SelectedRun::None
            }
        }
    };

    if matches!(selected, SelectedRun::None) {
        if json_output {
            print_json(&json!({
                "schema_version": CRON_JSON_SCHEMA_VERSION,
                "success": true,
                "command": "cron logs",
                "job_id": job.id,
                "run": Value::Null,
                "content": "",
            }))?;
        } else {
            install_ui::done_untrusted(&format!("No runs recorded yet for `{}`.", job.name));
        }
        return Ok(());
    }

    let chosen_log_file = match &selected {
        SelectedRun::Active(active) => active.log_file.as_deref(),
        SelectedRun::Completed(record) => record.log_file.as_deref(),
        SelectedRun::None => None,
    };

    let (log_content, initial_offset) = if let Some(log_file) = chosen_log_file {
        let full_path = store.job_logs_dir(&job.id).join(log_file);
        match std::fs::read(&full_path) {
            Ok(bytes) => {
                let offset = bytes.len() as u64;
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let rendered = if args.lines == 0 {
                    text
                } else {
                    let all_lines: Vec<&str> = text.lines().collect();
                    let start = all_lines.len().saturating_sub(args.lines);
                    let mut sliced = all_lines[start..].join("\n");
                    if !sliced.is_empty() {
                        sliced.push('\n');
                    }
                    sliced
                };
                (rendered, offset)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (String::new(), 0),
            Err(error) => return Err(LpmError::Io(error)),
        }
    } else {
        (String::new(), 0)
    };

    if json_output {
        let run_json = match &selected {
            SelectedRun::Active(active) => active_run_to_json(active),
            SelectedRun::Completed(record) => run_record_to_json(record),
            SelectedRun::None => Value::Null,
        };
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron logs",
            "job_id": job.id,
            "run": run_json,
            "content": log_content,
        }))?;
        return Ok(());
    }

    if log_content.is_empty() && !args.follow {
        match &selected {
            SelectedRun::Active(active) => {
                install_ui::done_untrusted(&format!(
                    "Run {} (running) has no captured log output yet.",
                    active.run_id
                ));
            }
            SelectedRun::Completed(record) => {
                install_ui::done_untrusted(&format!(
                    "Run {} ({}) produced no captured log output.",
                    record.run_id,
                    record.status.as_str()
                ));
            }
            SelectedRun::None => {}
        }
    } else if !log_content.is_empty() {
        print!("{}", lpm_common::sanitize_terminal_multiline(&log_content));
    }

    if args.follow
        && matches!(selected, SelectedRun::Active(_))
        && let Some(log_file) = chosen_log_file
    {
        follow_log_file(
            &store.job_logs_dir(&job.id).join(log_file),
            &lock_path,
            initial_offset,
        )?;
    }

    Ok(())
}

pub(crate) fn cmd_next(args: CronNextArgs, json_output: bool) -> Result<(), LpmError> {
    if args.count == 0 || args.count > MAX_NEXT_COUNT {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: format!("--count must be between 1 and {MAX_NEXT_COUNT}"),
        });
    }

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());

    let (expr, tz_override, resolved_job_name) = match CronExpr::parse(&args.target) {
        Ok(expr) => (expr, args.tz.clone(), None),
        Err(parse_err) => {
            let registry = store.load_registry().map_err(cron_err_to_lpm)?;
            let current_project = detect_current_project();
            match resolve_job(&registry, &args.target, None, current_project.as_deref()) {
                Ok(job) => {
                    let expr = CronExpr::parse(&job.schedule).map_err(cron_err_to_lpm)?;
                    let tz = args.tz.clone().or_else(|| job.tz.clone());
                    (expr, tz, Some(job.name.clone()))
                }
                Err(amb @ lpm_cron::CronError::NameAmbiguous { .. }) => {
                    return Err(cron_err_to_lpm(amb));
                }
                Err(_) => return Err(cron_err_to_lpm(parse_err)),
            }
        }
    };

    let tz = resolve_timezone(tz_override.as_deref()).map_err(cron_err_to_lpm)?;
    let now_ts = Timestamp::from_second(current_utc_secs()).unwrap_or(Timestamp::UNIX_EPOCH);
    let fires = next_n_fires(&expr, now_ts, &tz, args.count);
    let formatted: Vec<String> = fires.iter().map(ToString::to_string).collect();
    let epochs: Vec<i64> = fires.iter().map(|z| z.timestamp().as_second()).collect();

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron next",
            "expression": expr.raw(),
            "job_name": resolved_job_name,
            "description": expr.describe(),
            "timezone": tz.iana_name().unwrap_or("local"),
            "count": formatted.len(),
            "next_runs": formatted,
            "next_runs_utc": epochs,
        }))?;
        return Ok(());
    }

    println!("Schedule: {} ({})", expr.raw(), expr.describe());
    println!("Timezone: {}", tz.iana_name().unwrap_or("system local"));
    for (idx, fire) in formatted.iter().enumerate() {
        println!("  {}. {fire}", idx + 1);
    }

    Ok(())
}

pub(crate) fn cmd_repair(args: CronRepairArgs, json_output: bool) -> Result<(), LpmError> {
    refuse_inside_script_child()?;

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let registry = store.load_registry().map_err(cron_err_to_lpm)?;
    let local_tz = TimeZone::system();
    let before = inspect_os_dispatcher(root.root());
    let expected_exe = resolve_stable_exe(root.root())?;

    if args.dry_run {
        if json_output {
            print_json(&json!({
                "schema_version": CRON_JSON_SCHEMA_VERSION,
                "success": true,
                "command": "cron repair",
                "dry_run": true,
                "backend": before.backend.as_str(),
                "currently_installed": before.installed,
                "registered_executable": before.registered_exe.as_ref().map(|p| p.display().to_string()),
                "expected_executable": expected_exe.display().to_string(),
                "enabled_jobs": registry.jobs.iter().filter(|j| j.enabled).count(),
            }))?;
        } else {
            install_ui::done_untrusted(&format!(
                "Dry run: would sync {} dispatcher (exe={})",
                before.backend.as_str(),
                expected_exe.display()
            ));
        }
        return Ok(());
    }

    let captured_path = capture_sanitized_path(root.root());
    let sync = with_cron_ops_lock(&store, || {
        let fresh_reg = store.load_registry().map_err(cron_err_to_lpm)?;
        let fresh_hints = compile_wake_hints(&fresh_reg.jobs, &local_tz);
        let sync = sync_os_dispatcher(root.root(), &fresh_hints)?;
        let now_utc = current_utc_secs();
        store
            .update_registry(now_utc, |reg| {
                for job in &mut reg.jobs {
                    let needs_refresh = job
                        .captured_path
                        .as_ref()
                        .is_none_or(|dirs| dirs.iter().any(|d| !d.is_dir()));
                    if needs_refresh {
                        job.captured_path = Some(captured_path.clone());
                        job.updated_at = now_utc;
                    }
                }
                Ok(())
            })
            .map_err(cron_err_to_lpm)?;
        Ok(sync)
    })?;

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron repair",
            "dry_run": false,
            "backend": sync.backend.as_str(),
            "dispatcher_installed": sync.installed,
            "executable": sync.executable.display().to_string(),
            "warnings": sync.warnings,
        }))?;
    } else if sync.installed {
        install_ui::done_untrusted(&format!(
            "Repaired {} cron dispatcher ({})",
            sync.backend.as_str(),
            sync.executable.display()
        ));
    } else {
        install_ui::done("No enabled cron jobs; removed OS dispatcher entry.");
    }
    for warn in &sync.warnings {
        output::warn(&warn.message);
    }

    Ok(())
}

/// Require explicit interactive TTY confirmation (refusing piped stdin and
/// offering no `--yes` bypass) whenever an env profile pulls secrets from LPM Vault.
fn confirm_vault_secret_grant(
    job_name: &str,
    env_profile: &str,
    vault_keys: &[String],
    json_output: bool,
) -> Result<(), LpmError> {
    if json_output || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(LpmError::Cron {
            code: "cron.vault_confirmation_required",
            message: format!(
                "cron job `{job_name}` attaches {} Vault secret(s) from profile `{env_profile}`; run interactively in a terminal to confirm granting unattended Vault access",
                vault_keys.len()
            ),
        });
    }

    let key_preview = if vault_keys.len() <= 8 {
        vault_keys.join(", ")
    } else {
        format!(
            "{} (+{} more)",
            vault_keys[..8].join(", "),
            vault_keys.len() - 8
        )
    };
    eprintln!(
        "Cron job `{job_name}` will run unattended with {} Vault secret(s) from `{env_profile}`: {key_preview}",
        vault_keys.len()
    );
    let confirmed = cliclack::confirm("Grant unattended Vault secret access to this cron job?")
        .initial_value(false)
        .interact()
        .map_prompt_err(|error| LpmError::Cron {
            code: "cron.vault_confirmation_required",
            message: format!("confirmation aborted: {error}"),
        })?;
    if !confirmed {
        return Err(LpmError::Cron {
            code: "cron.vault_confirmation_required",
            message: "Vault secret access was not confirmed; cron job not registered".to_string(),
        });
    }
    Ok(())
}

fn interactive_add_wizard(args: &CronAddArgs) -> Result<(String, String, CronTarget), LpmError> {
    let name: String = cliclack::input("Job name (lowercase letters, digits, `-`, `_`)")
        .validate(|input: &String| validate_job_name(input).map_err(|e| e.to_string()))
        .interact()
        .map_prompt_err(|e| LpmError::Cron {
            code: "cron.invalid_name",
            message: e.to_string(),
        })?;

    let schedule: String = cliclack::select("Schedule")
        .item("@hourly".to_string(), "Every hour (@hourly)", "0 * * * *")
        .item(
            "@daily".to_string(),
            "Every day at midnight (@daily)",
            "0 0 * * *",
        )
        .item(
            "0 9 * * MON-FRI".to_string(),
            "Weekdays at 09:00",
            "0 9 * * MON-FRI",
        )
        .item(
            "@weekly".to_string(),
            "Every Sunday at midnight (@weekly)",
            "0 0 * * 0",
        )
        .item("custom".to_string(), "Custom 5-field cron expression", "")
        .interact()
        .map_prompt_err(|e| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: e.to_string(),
        })?;

    let schedule = if schedule == "custom" {
        cliclack::input("Cron expression (min hour dom month dow)")
            .validate(|input: &String| {
                CronExpr::parse(input)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .interact()
            .map_prompt_err(|e| LpmError::Cron {
                code: "cron.schedule_invalid",
                message: e.to_string(),
            })?
    } else {
        schedule
    };

    let target = if args.script.is_some()
        || args.task.is_some()
        || args.file.is_some()
        || args.lpm.is_some()
        || !args.command_args.is_empty()
    {
        extract_target(args)?
    } else {
        let kind: &str = cliclack::select("What should this job run?")
            .item("script", "package.json script", "lpm run <script>")
            .item("lpm", "Built-in lpm command", "e.g. cache prune, audit")
            .item("exec", "Direct command", "program + args")
            .interact()
            .map_prompt_err(|e| LpmError::Cron {
                code: "cron.schedule_invalid",
                message: e.to_string(),
            })?;
        match kind {
            "script" => {
                let script_name: String = cliclack::input("Script name in package.json")
                    .interact()
                    .map_prompt_err(|e| LpmError::Cron {
                        code: "cron.schedule_invalid",
                        message: e.to_string(),
                    })?;
                CronTarget::Script {
                    name: script_name,
                    args: Vec::new(),
                }
            }
            "lpm" => {
                let raw: String = cliclack::input("lpm subcommand arguments (e.g. `cache prune`)")
                    .interact()
                    .map_prompt_err(|e| LpmError::Cron {
                        code: "cron.schedule_invalid",
                        message: e.to_string(),
                    })?;
                let parsed = shlex::split(&raw).ok_or_else(|| LpmError::Cron {
                    code: "cron.schedule_invalid",
                    message: "unbalanced quotes in --lpm arguments".to_string(),
                })?;
                CronTarget::Lpm { args: parsed }
            }
            _ => {
                let raw: String = cliclack::input("Command (program and optional arguments)")
                    .interact()
                    .map_prompt_err(|e| LpmError::Cron {
                        code: "cron.schedule_invalid",
                        message: e.to_string(),
                    })?;
                let parsed = shlex::split(&raw).ok_or_else(|| LpmError::Cron {
                    code: "cron.schedule_invalid",
                    message: "unbalanced quotes in command".to_string(),
                })?;
                let Some((program, rest)) = parsed.split_first() else {
                    return Err(LpmError::Cron {
                        code: "cron.schedule_invalid",
                        message: "command cannot be empty".to_string(),
                    });
                };
                CronTarget::Exec {
                    program: program.clone(),
                    args: rest.to_vec(),
                }
            }
        }
    };

    Ok((name, schedule, target))
}

fn extract_target(args: &CronAddArgs) -> Result<CronTarget, LpmError> {
    let explicit_count = usize::from(args.script.is_some())
        + usize::from(args.task.is_some())
        + usize::from(args.file.is_some())
        + usize::from(args.lpm.is_some());

    if explicit_count > 1 {
        return Err(LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "specify exactly one target: --script, --task, --file, --lpm, or `-- <program> [args...]`".to_string(),
        });
    }

    if let Some(ref script) = args.script {
        return Ok(CronTarget::Script {
            name: script.clone(),
            args: args.command_args.clone(),
        });
    }
    if let Some(ref task) = args.task {
        if !args.command_args.is_empty() {
            return Err(LpmError::Cron {
                code: "cron.schedule_invalid",
                message: "trailing arguments after `--` are not supported with --task".to_string(),
            });
        }
        return Ok(CronTarget::Task {
            name: task.clone(),
            cached: args.cached,
        });
    }
    if let Some(ref file) = args.file {
        return Ok(CronTarget::File {
            path: file.clone(),
            args: args.command_args.clone(),
        });
    }
    if let Some(ref lpm_cmd) = args.lpm {
        if !args.command_args.is_empty() {
            return Err(LpmError::Cron {
                code: "cron.schedule_invalid",
                message: "trailing arguments after `--` are not supported with --lpm; include arguments inside `--lpm \"...\"`".to_string(),
            });
        }
        let parsed = shlex::split(lpm_cmd).ok_or_else(|| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "unbalanced quotes in --lpm arguments".to_string(),
        })?;
        if parsed.is_empty() {
            return Err(LpmError::Cron {
                code: "cron.schedule_invalid",
                message: "--lpm command cannot be empty".to_string(),
            });
        }
        return Ok(CronTarget::Lpm { args: parsed });
    }
    if let Some((program, rest)) = args.command_args.split_first() {
        return Ok(CronTarget::Exec {
            program: program.clone(),
            args: rest.to_vec(),
        });
    }

    Err(LpmError::Cron {
        code: "cron.schedule_invalid",
        message: "missing execution target: pass one of --script, --task, --file, --lpm, or `-- <program> [args...]`".to_string(),
    })
}

fn selector_scope_filter(project: Option<&Path>, global: bool) -> Option<Option<PathBuf>> {
    if global {
        Some(None)
    } else if let Some(p) = project {
        let canonical = canonicalize_project_path(p).unwrap_or_else(|_| p.to_path_buf());
        Some(Some(canonical))
    } else {
        None
    }
}

pub(super) fn with_cron_ops_lock<T>(
    store: &CronStore,
    f: impl FnOnce() -> Result<T, LpmError>,
) -> Result<T, LpmError> {
    store.ensure_layout().map_err(cron_err_to_lpm)?;
    let lock_file = lpm_cron::open_lock_file(&store.ops_lock_path()).map_err(cron_err_to_lpm)?;
    let mut lock = fd_lock::RwLock::new(lock_file);
    let _guard = lock.write().map_err(LpmError::Io)?;
    f()
}

fn symlink_safe_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // Never collapse `..` lexically across a symlinked path
                // component: resolve the symlink target first so `symlink/..`
                // follows OS filesystem semantics, while preserving symlinks
                // not followed by `..` (e.g. `./current/job.sh`), preserving
                // `..` after dangling symlinks, and never producing `/..`.
                match std::fs::symlink_metadata(&out) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if let Ok(resolved) = canonicalize_project_path(&out) {
                            out = resolved;
                            out.pop();
                        } else {
                            out.push(comp.as_os_str());
                        }
                    }
                    _ => {
                        let last = out.components().next_back();
                        if matches!(last, Some(Component::Normal(_))) {
                            out.pop();
                        } else if !matches!(last, Some(Component::RootDir)) {
                            out.push(comp.as_os_str());
                        }
                    }
                }
            }
            _ => out.push(comp.as_os_str()),
        }
    }
    normalize_project_path(out)
}

fn resolve_relative_target_paths(
    target: CronTarget,
    scope: &JobScope,
    explicit_cwd: Option<&Path>,
) -> Result<CronTarget, LpmError> {
    let base_dir = match explicit_cwd {
        Some(cwd) => canonicalize_project_path(cwd).map_err(|error| LpmError::Cron {
            code: "cron.project_missing",
            message: format!("invalid --cwd {}: {error}", cwd.display()),
        })?,
        None => std::env::current_dir()
            .and_then(|d| canonicalize_project_path(&d))
            .map_err(LpmError::Io)?,
    };

    let resolve_against_base = |rel: &Path| -> PathBuf {
        // Normalize without dereferencing symlinks unless `..` crosses one, so
        // symlinked targets like `./current/job.sh` stay stable across releases
        // while `./current/../shared/job.sh` preserves OS symlink semantics.
        symlink_safe_normalize(&base_dir.join(rel))
    };

    match target {
        CronTarget::File { path, args } if !path.is_absolute() => {
            let resolved = resolve_against_base(&path);
            let stored = match scope.project_root() {
                Some(root) if resolved.starts_with(root) => resolved
                    .strip_prefix(root)
                    .map_or_else(|_| resolved.clone(), Path::to_path_buf),
                _ => resolved,
            };
            Ok(CronTarget::File { path: stored, args })
        }
        CronTarget::Exec { program, args }
            if !Path::new(&program).is_absolute()
                && (program.contains('/') || program.contains('\\')) =>
        {
            let resolved = resolve_against_base(Path::new(&program));
            let stored = match scope.project_root() {
                Some(root) if resolved.starts_with(root) => {
                    let rel = resolved
                        .strip_prefix(root)
                        .map_or_else(|_| resolved.clone(), Path::to_path_buf);
                    if rel.components().count() == 1 {
                        format!("./{}", rel.display())
                    } else {
                        rel.display().to_string()
                    }
                }
                _ => resolved.display().to_string(),
            };
            Ok(CronTarget::Exec {
                program: stored,
                args,
            })
        }
        other => Ok(other),
    }
}

/// Unified registration validator for `cron add`, `--dry-run`, `update --cwd`,
/// and the interactive wizard. Checks folder safety, workspace filter, target
/// existence (script, task, file, program against captured `PATH`, or `lpm`
/// subcommand), and returns structured warnings for missing pinned runtimes.
fn validate_job_registration(
    scope: &JobScope,
    target: &CronTarget,
    captured_path: &[PathBuf],
    lpm_home: &Path,
) -> Result<Vec<CronWarning>, LpmError> {
    let mut warnings = Vec::new();
    let mut pinned_bins = Vec::new();
    let work_dir = match scope {
        JobScope::Global => dirs::home_dir().unwrap_or_else(|| lpm_home.to_path_buf()),
        JobScope::Project { root, .. } => {
            verify_safe_project_dir(root).map_err(cron_err_to_lpm)?;
            let (bins, runtime_warnings) = resolve_installed_pinned_runtimes(root);
            pinned_bins = bins;
            warnings.extend(runtime_warnings);
            root.clone()
        }
    };

    let matched_member_dirs: Option<Vec<PathBuf>> = match scope {
        JobScope::Project {
            root,
            filter: Some(filter),
            ..
        } => {
            let ws = lpm_runner::dotenv::discover_workspace_for_dir(root)?.ok_or_else(|| {
                LpmError::Cron {
                    code: "cron.target_invalid",
                    message: format!(
                        "--filter `{filter}` requires a workspace (none found at {})",
                        root.display()
                    ),
                }
            })?;
            let ws_graph = lpm_task::graph::WorkspaceGraph::from_workspace(&ws);
            let expr = lpm_task::filter::parse(filter).map_err(|error| LpmError::Cron {
                code: "cron.target_invalid",
                message: format!("invalid --filter `{filter}`: {error}"),
            })?;
            let engine = lpm_task::filter::FilterEngine::new(&ws_graph, &ws.root);
            let matched = engine.evaluate(&[expr]).map_err(|error| LpmError::Cron {
                code: "cron.target_invalid",
                message: format!("invalid --filter `{filter}`: {error}"),
            })?;
            if matched.is_empty() {
                let available: Vec<&str> =
                    ws_graph.members.iter().map(|m| m.name.as_str()).collect();
                let hint = if available.is_empty() {
                    String::new()
                } else {
                    format!(" (available members: {})", available.join(", "))
                };
                return Err(LpmError::Cron {
                    code: "cron.target_invalid",
                    message: format!("no workspace member matched --filter `{filter}`{hint}"),
                });
            }
            Some(
                matched
                    .into_iter()
                    .map(|idx| ws_graph.members[idx].path.clone())
                    .collect(),
            )
        }
        _ => None,
    };

    match target {
        CronTarget::Script { name, .. } => {
            let dirs_to_check: Vec<PathBuf> =
                matched_member_dirs.unwrap_or_else(|| vec![work_dir.clone()]);
            let found = dirs_to_check
                .iter()
                .any(|dir| package_json_has_script(dir, name));
            if !found {
                return Err(LpmError::Cron {
                    code: "cron.target_invalid",
                    message: format!(
                        "script `{name}` not found in package.json under {}",
                        work_dir.display()
                    ),
                });
            }
        }
        CronTarget::Task { name, .. } => {
            let dirs_to_check: Vec<PathBuf> =
                matched_member_dirs.unwrap_or_else(|| vec![work_dir.clone()]);
            let ws_root: Option<PathBuf> = match scope {
                JobScope::Project { root, .. } => {
                    let boundary = resolve_workspace_boundary(root);
                    Some(boundary)
                }
                JobScope::Global => None,
            };
            let root_cfg = match ws_root.as_deref() {
                Some(root_dir) => read_lpm_json_checked(root_dir)?,
                None => None,
            };
            let root_has_task = root_cfg
                .as_ref()
                .is_some_and(|cfg| cfg.tasks.contains_key(name));

            let mut found = false;
            for dir in &dirs_to_check {
                let canon_dir = canonicalize_project_path(dir).unwrap_or_else(|_| dir.clone());
                let is_root_dir = ws_root.as_deref().is_some_and(|r| r == canon_dir);
                if is_root_dir {
                    if root_has_task {
                        found = true;
                        break;
                    }
                } else {
                    let member_cfg = read_lpm_json_checked(dir)?;
                    let member_declares_task = member_cfg
                        .as_ref()
                        .is_some_and(|cfg| cfg.tasks.contains_key(name));
                    // Workspace root tasks are inherited by a member only when
                    // the member explicitly declares the task or defines a
                    // matching script in its package.json (root `command` is
                    // never inherited into members lacking that script/task).
                    let inherits_root_task = root_has_task && package_json_has_script(dir, name);
                    if member_declares_task || inherits_root_task {
                        found = true;
                        break;
                    }
                }
            }
            if !found {
                let script_hint = if dirs_to_check
                    .iter()
                    .any(|dir| package_json_has_script(dir, name))
                {
                    format!(" (found package.json script `{name}`; use `--script {name}` instead)")
                } else {
                    String::new()
                };
                return Err(LpmError::Cron {
                    code: "cron.target_invalid",
                    message: format!(
                        "task `{name}` not found in lpm.json under {}{script_hint}",
                        work_dir.display()
                    ),
                });
            }
        }
        CronTarget::File { path, .. } => {
            let resolved = if path.is_absolute() {
                path.clone()
            } else {
                work_dir.join(path)
            };
            if !resolved.is_file() {
                return Err(LpmError::Cron {
                    code: "cron.target_invalid",
                    message: format!("target file not found: {}", resolved.display()),
                });
            }
        }
        CronTarget::Exec { program, .. } => {
            validate_exec_program(&work_dir, program, captured_path, &pinned_bins, lpm_home)?;
        }
        CronTarget::Lpm { args } => {
            validate_lpm_subcommand(args, lpm_home)?;
        }
    }

    Ok(warnings)
}

fn package_json_has_script(dir: &Path, name: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(dir.join("package.json")) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    manifest
        .get("scripts")
        .and_then(|s| s.get(name))
        .and_then(Value::as_str)
        .is_some()
}

fn read_lpm_json_checked(
    dir: &Path,
) -> Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, LpmError> {
    lpm_runner::lpm_json::read_lpm_json(dir).map_err(|error| LpmError::Cron {
        code: "cron.target_invalid",
        message: format!("failed to parse {}/lpm.json: {error}", dir.display()),
    })
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn validate_exec_program(
    work_dir: &Path,
    program: &str,
    captured_path: &[PathBuf],
    pinned_bins: &[PathBuf],
    lpm_home: &Path,
) -> Result<(), LpmError> {
    let p = Path::new(program);
    if p.is_absolute() || program.contains('/') || program.contains('\\') {
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            work_dir.join(p)
        };
        if !is_executable_file(&resolved) {
            return Err(LpmError::Cron {
                code: "cron.target_invalid",
                message: format!(
                    "executable not found or not executable: {}",
                    resolved.display()
                ),
            });
        }
        return Ok(());
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    search_dirs.extend(pinned_bins.iter().cloned());
    let lpm_bin = lpm_home.join("bin");
    if lpm_bin.is_dir() {
        search_dirs.push(lpm_bin);
    }
    search_dirs.extend(captured_path.iter().cloned());

    let found = search_dirs.iter().any(|dir| {
        let direct = dir.join(program);
        if is_executable_file(&direct) {
            return true;
        }
        #[cfg(windows)]
        {
            let pathext =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
            for ext in pathext.split(';').map(str::trim).filter(|e| !e.is_empty()) {
                if dir.join(format!("{program}{ext}")).is_file() {
                    return true;
                }
            }
        }
        false
    });

    if !found {
        return Err(LpmError::Cron {
            code: "cron.target_invalid",
            message: format!(
                "program `{program}` not found in captured PATH (pass an absolute path or add its directory to PATH)"
            ),
        });
    }
    Ok(())
}

fn validate_lpm_subcommand(args: &[String], lpm_home: &Path) -> Result<(), LpmError> {
    let Some(first) = args.first() else {
        return Err(LpmError::Cron {
            code: "cron.target_invalid",
            message: "--lpm command cannot be empty".to_string(),
        });
    };
    if first.eq_ignore_ascii_case("lpm")
        || first.eq_ignore_ascii_case("lpm-rs")
        || first.eq_ignore_ascii_case("lpm.exe")
    {
        return Err(LpmError::Cron {
            code: "cron.target_invalid",
            message: "omit the leading `lpm` in --lpm (example: `--lpm \"cache prune\"`)"
                .to_string(),
        });
    }
    if first.starts_with('-') {
        return Err(LpmError::Cron {
            code: "cron.target_invalid",
            message: format!("expected an lpm subcommand in --lpm, found flag `{first}`"),
        });
    }

    let current_lpm = std::env::current_exe().map_err(LpmError::Io)?;
    let probe_first = std::process::Command::new(&current_lpm)
        .args(["help", first])
        .env("LPM_HOME", lpm_home)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(LpmError::Io)?;
    if !probe_first.status.success() {
        return Err(LpmError::Cron {
            code: "cron.target_invalid",
            message: format!("unknown lpm subcommand `{first}` in --lpm"),
        });
    }

    // If the subcommand itself has nested subcommands (e.g. `cache prune`),
    // also validate the second non-flag token when provided.
    let help_text = String::from_utf8_lossy(&probe_first.stdout);
    if help_text.contains("\nCommands:")
        && let Some(second) = args.get(1)
        && !second.starts_with('-')
    {
        let probe_second = std::process::Command::new(&current_lpm)
            .args(["help", first, second])
            .env("LPM_HOME", lpm_home)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(LpmError::Io)?;
        if !probe_second.status.success() {
            return Err(LpmError::Cron {
                code: "cron.target_invalid",
                message: format!("unknown lpm subcommand `{first} {second}` in --lpm"),
            });
        }
    }

    Ok(())
}

fn is_job_lock_held(lock_path: &Path) -> bool {
    if !lock_path.exists() {
        return false;
    }
    let Ok(file) = lpm_cron::open_lock_file(lock_path) else {
        return false;
    };
    let mut rw = fd_lock::RwLock::new(file);
    matches!(rw.try_write(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
}

fn format_run_exit_detail(run: &RunRecord) -> String {
    if let Some(code) = run.exit_code {
        format!(", exit {code}")
    } else if let Some(sig) = run.signal {
        format!(", signal {sig}")
    } else {
        String::new()
    }
}

fn active_run_to_json(active: &ActiveRunMarker) -> Value {
    let elapsed_secs = current_utc_secs()
        .saturating_sub(active.started_at_utc)
        .max(0) as u64;
    json!({
        "run_id": active.run_id,
        "job_id": active.job_id,
        "slot_utc": active.slot_utc,
        "started_at_utc": active.started_at_utc,
        "ended_at_utc": Value::Null,
        "duration_ms": elapsed_secs.saturating_mul(1000),
        "exit_code": Value::Null,
        "signal": Value::Null,
        "status": "running",
        "trigger": active.trigger,
        "message": Value::Null,
        "log_file": active.log_file,
        "lpm_version": active.lpm_version,
    })
}

fn follow_log_file(path: &Path, lock_path: &Path, initial_offset: u64) -> Result<(), LpmError> {
    let mut stdout = std::io::stdout();
    follow_log_file_into(path, lock_path, initial_offset, &mut stdout)
}

fn follow_log_file_into<W: std::io::Write>(
    path: &Path,
    lock_path: &Path,
    initial_offset: u64,
    out: &mut W,
) -> Result<(), LpmError> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file: Option<std::fs::File> = None;
    let mut buf = [0u8; 4096];
    loop {
        if file.is_none() {
            match std::fs::File::open(path) {
                Ok(mut opened) => {
                    opened
                        .seek(SeekFrom::Start(initial_offset))
                        .map_err(LpmError::Io)?;
                    file = Some(opened);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if !is_job_lock_held(lock_path) {
                        return Ok(());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
                Err(error) => return Err(LpmError::Io(error)),
            }
        }

        let f = file.as_mut().expect("opened above");
        match f.read(&mut buf) {
            Ok(0) => {
                // Exit cleanly once the job's execution lock is released and EOF is reached.
                if !is_job_lock_held(lock_path) {
                    // Drain any final bytes flushed right before lock release.
                    loop {
                        match f.read(&mut buf) {
                            Ok(0) => return Ok(()),
                            Ok(n) => {
                                let text = String::from_utf8_lossy(&buf[..n]);
                                let safe = lpm_common::sanitize_terminal_multiline(&text);
                                out.write_all(safe.as_bytes()).map_err(LpmError::Io)?;
                                out.flush().map_err(LpmError::Io)?;
                            }
                            Err(error) => return Err(LpmError::Io(error)),
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                let safe = lpm_common::sanitize_terminal_multiline(&text);
                out.write_all(safe.as_bytes()).map_err(LpmError::Io)?;
                out.flush().map_err(LpmError::Io)?;
            }
            Err(error) => return Err(LpmError::Io(error)),
        }
    }
}

fn job_to_json(job: &CronJob) -> Value {
    json!({
        "id": job.id,
        "name": job.name,
        "scope": match &job.scope {
            JobScope::Global => "global",
            JobScope::Project { .. } => "project",
        },
        "project_root": job.scope.project_root().map(|p| p.display().to_string()),
        "schedule": job.schedule,
        "timezone": job.tz,
        "target_kind": job.target.kind_label(),
        "target_summary": job.target.summary(),
        "env_profile": job.env_profile,
        "timeout_secs": job.timeout_secs,
        "overlap": job.overlap,
        "catch_up": job.catch_up,
        "jitter_secs": job.jitter_secs,
        "log_policy": job.log_policy,
        "enabled": job.enabled,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
    })
}

fn job_view_to_json(view: &JobView) -> Value {
    json!({
        "id": view.job.id,
        "name": view.job.name,
        "scope": match &view.job.scope {
            JobScope::Global => "global",
            JobScope::Project { .. } => "project",
        },
        "project_root": view.job.scope.project_root().map(|p| p.display().to_string()),
        "in_current_project": view.in_current_project,
        "schedule": view.job.schedule,
        "schedule_description": view.schedule_description,
        "timezone": view.job.tz,
        "target_kind": view.job.target.kind_label(),
        "target_summary": view.job.target.summary(),
        "enabled": view.job.enabled,
        "state": view.state.as_str(),
        "next_run": view.next_fire_rfc3339,
        "next_run_utc": view.next_fire_utc,
        "last_run": view.last_run.as_ref().map(run_record_to_json),
    })
}

fn run_record_to_json(run: &RunRecord) -> Value {
    json!({
        "run_id": run.run_id,
        "job_id": run.job_id,
        "slot_utc": run.slot_utc,
        "started_at_utc": run.started_at_utc,
        "ended_at_utc": run.ended_at_utc,
        "duration_ms": run.duration_ms,
        "exit_code": run.exit_code,
        "signal": run.signal,
        "status": run.status.as_str(),
        "trigger": run.trigger,
        "message": run.message,
        "log_file": run.log_file,
        "lpm_version": run.lpm_version,
    })
}

fn print_json(value: &Value) -> Result<(), LpmError> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(LpmError::from)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_parser_handles_units_and_rejects_garbage() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("1h").unwrap(), 3600);
        assert_eq!(parse_duration_secs("2d").unwrap(), 172_800);
        assert_eq!(parse_duration_secs("45").unwrap(), 45);
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("10x").is_err());
        assert!(parse_timeout_secs("0s").is_err());
        assert!(parse_timeout_secs("8d").is_err());
        assert!(parse_timeout_secs("7d").is_ok());
        assert!(parse_jitter_secs("25h").is_err());
        assert!(parse_jitter_secs("24h").is_ok());
    }

    #[test]
    fn normalize_project_path_strips_windows_verbatim_drive_prefix() {
        assert_eq!(
            normalize_project_path(PathBuf::from(r"\\?\C:\Temp\lpm-cron-win-proj")),
            PathBuf::from(r"C:\Temp\lpm-cron-win-proj")
        );
        assert_eq!(
            normalize_project_path(PathBuf::from("/tmp/project")),
            PathBuf::from("/tmp/project")
        );
    }

    #[test]
    fn follow_does_not_skip_output_written_while_it_attaches() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("run.log");
        let lock_path = dir.path().join("job.lock");

        // Initial snapshot written before `--follow` attaches.
        std::fs::write(&log_path, b"line-1\n").unwrap();
        let initial_bytes = std::fs::read(&log_path).unwrap();
        let initial_offset = initial_bytes.len() as u64;

        // Output written AFTER the initial read and BEFORE `follow_log_file_into`
        // opens the file (the gap where seeking to `End(0)` used to drop lines).
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .unwrap();
            f.write_all(b"line-2-during-attach\n").unwrap();
            f.flush().unwrap();
        }

        let mut followed = Vec::new();
        follow_log_file_into(&log_path, &lock_path, initial_offset, &mut followed).unwrap();
        let followed_text = String::from_utf8(followed).unwrap();
        assert_eq!(followed_text, "line-2-during-attach\n");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_safe_normalize_preserves_direct_symlinks_and_resolves_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonicalize_project_path(dir.path()).unwrap();
        let v1 = root.join("releases").join("v1");
        let shared = root.join("releases").join("shared");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::os::unix::fs::symlink(&v1, root.join("current")).unwrap();

        // Direct symlink path stays un-canonicalized.
        let direct = symlink_safe_normalize(&root.join("./current/job.sh"));
        assert_eq!(direct, root.join("current").join("job.sh"));

        // `..` crossing a symlink resolves the symlink first to match OS semantics.
        let parent_crossing = symlink_safe_normalize(&root.join("./current/../shared/job.sh"));
        assert_eq!(parent_crossing, shared.join("job.sh"));

        // `..` at filesystem root stays `/` rather than producing `/..`.
        assert_eq!(symlink_safe_normalize(Path::new("/..")), PathBuf::from("/"));
        assert_eq!(
            symlink_safe_normalize(Path::new("/../../tmp")),
            PathBuf::from("/tmp")
        );

        // Dangling symlink followed by `..` does not lexically collapse away the symlink.
        std::os::unix::fs::symlink(root.join("missing-target"), root.join("dangling")).unwrap();
        let dangling = symlink_safe_normalize(&root.join("./dangling/../job.sh"));
        assert_eq!(dangling, root.join("dangling").join("..").join("job.sh"));
    }
}
