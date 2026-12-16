//! User-facing `lpm cron` subcommand implementations.

use super::platform::{
    cron_err_to_lpm, inspect_os_dispatcher, macos_tcc_protected_folder, resolve_stable_exe,
    sync_os_dispatcher,
};
use super::runner::{execute_job, resolve_unattended_env};
use super::tick::current_utc_secs;
use crate::cli::args::cron::{
    CronAddArgs, CronListArgs, CronLogsArgs, CronNextArgs, CronRemoveArgs, CronRepairArgs,
    CronRunArgs, CronSelectorArgs, CronShowArgs, CronUpdateArgs,
};
use crate::{install_ui, output};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use lpm_common::{LpmError, LpmRoot};
use lpm_cron::{
    CronExpr, CronJob, CronStore, CronTarget, JobScope, JobView, ProjectIdentity, RunRecord,
    RunTrigger, build_snapshot, compile_wake_hints, has_duplicate_in_scope, next_n_fires,
    read_recent_runs, resolve_job, resolve_timezone, validate_job_name,
};
use serde_json::{Value, json};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

/// Schema version for `lpm cron --json` output envelopes.
pub const CRON_JSON_SCHEMA_VERSION: u32 = 1;

const LPM_SCRIPT_CHILD_ENV: &str = "LPM_SCRIPT_CHILD";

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

fn normalize_project_path(path: PathBuf) -> PathBuf {
    if let Some(plain) = path
        .to_str()
        .and_then(crate::project_fs::plain_drive_path)
    {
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
            return Some(
                canonicalize_project_path(cur).unwrap_or_else(|_| cur.to_path_buf()),
            );
        }
        cur = cur.parent()?;
    }
}

pub(crate) fn cmd_add(args: CronAddArgs, json_output: bool) -> Result<(), LpmError> {
    refuse_inside_script_child()?;

    let root = LpmRoot::from_env()?;
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();

    let (name, schedule, target) = if args.name.is_none()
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

    // Dry-resolve --env at registration time; require TTY-only confirmation
    // (no `--yes` bypass) when LPM Vault secrets are attached.
    let mut vault_confirmed = false;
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
        }
    }

    let mut job = CronJob::new(
        name,
        scope,
        schedule,
        args.tz.clone(),
        target,
        now_utc,
    )
    .map_err(cron_err_to_lpm)?;
    job.env_profile = args.env.clone();
    job.vault_confirmed = vault_confirmed;
    if let Some(ref timeout_str) = args.timeout {
        job.timeout_secs = parse_duration_secs(timeout_str)?;
    }
    job.overlap = args.overlap.into();
    job.catch_up = args.catch_up.into();
    if let Some(ref jitter_str) = args.jitter {
        job.jitter_secs = parse_duration_secs(jitter_str)?;
    }
    job.log_policy = args.log_policy.into();
    job.enabled = !args.paused;

    let now_ts = Timestamp::from_second(now_utc).unwrap_or(Timestamp::UNIX_EPOCH);
    let preview_fires: Vec<String> = next_n_fires(&parsed_expr, now_ts, &tz, 3)
        .into_iter()
        .map(|z| z.to_string())
        .collect();

    let mut warnings = Vec::new();
    if cfg!(target_os = "macos")
        && let Some(project_root) = job.scope.project_root()
        && let Some(folder) = macos_tcc_protected_folder(project_root)
    {
        warnings.push(format!(
            "project is inside macOS protected folder `{folder}`; background LaunchAgents may hit EPERM until folder access is granted"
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
                output::warn(warn);
            }
        }
        return Ok(());
    }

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

    let local_tz = TimeZone::system();
    let hints = compile_wake_hints(&registry.jobs, &local_tz);
    let sync = match sync_os_dispatcher(root.root(), &hints) {
        Ok(outcome) => outcome,
        Err(error) => {
            // Fail closed: roll back the newly inserted job if OS registration failed.
            let rollback_id = job.id;
            let _ = store.update_registry(now_utc, |reg| {
                reg.jobs.retain(|j| j.id != rollback_id);
                Ok(())
            });
            return Err(error);
        }
    };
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
            output::warn(warn);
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

        let last = view.last_run.as_ref().map_or_else(
            || "never".to_string(),
            |r| r.status.as_str().to_string(),
        );
        let next = view
            .next_fire_rfc3339
            .as_deref()
            .unwrap_or("paused");
        println!(
            "  {:<20} {:<15} {:<24} next={}  last={}  [{}]",
            view.job.name,
            view.state.as_str(),
            view.schedule_description,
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
            println!(
                "  {}  {:<18}  exit={:?}  {}ms",
                run.run_id,
                run.status.as_str(),
                run.exit_code,
                run.duration_ms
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

    let existing_reg = store.load_registry().map_err(cron_err_to_lpm)?;
    let existing = resolve_job(
        &existing_reg,
        &args.name,
        scope_filter.as_ref().map(|opt| opt.as_deref()),
        current_project.as_deref(),
    )
    .map_err(cron_err_to_lpm)?
    .clone();

    let mut updated = existing.clone();
    if let Some(ref sched) = args.schedule {
        CronExpr::parse(sched).map_err(cron_err_to_lpm)?;
        updated.schedule = sched.clone();
    }
    if args.clear_tz {
        updated.tz = None;
    } else if let Some(ref tz_name) = args.tz {
        resolve_timezone(Some(tz_name)).map_err(cron_err_to_lpm)?;
        updated.tz = Some(tz_name.clone());
    }
    if let Some(ref new_cwd) = args.cwd {
        let canonical = canonicalize_project_path(new_cwd).map_err(|error| LpmError::Cron {
            code: "cron.project_missing",
            message: format!("invalid --cwd {}: {error}", new_cwd.display()),
        })?;
        let identity = ProjectIdentity::capture(&canonical).map_err(cron_err_to_lpm)?;
        let filter = match &updated.scope {
            JobScope::Project { filter, .. } => filter.clone(),
            JobScope::Global => None,
        };
        updated.scope = JobScope::Project {
            root: canonical,
            identity: Some(identity),
            filter,
        };
    }
    if args.clear_env {
        updated.env_profile = None;
        updated.vault_confirmed = false;
    } else if let Some(ref env_profile) = args.env {
        let env_dir = updated
            .scope
            .project_root()
            .map(Path::to_path_buf)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| root.root().to_path_buf());
        let resolved = resolve_unattended_env(&env_dir, Some(env_profile))?;
        if !resolved.vault_keys.is_empty() {
            confirm_vault_secret_grant(&updated.name, env_profile, &resolved.vault_keys, json_output)?;
            updated.vault_confirmed = true;
        } else {
            updated.vault_confirmed = false;
        }
        updated.env_profile = Some(env_profile.clone());
    }
    if let Some(ref t) = args.timeout {
        updated.timeout_secs = parse_duration_secs(t)?;
    }
    if let Some(overlap) = args.overlap {
        updated.overlap = overlap.into();
    }
    if let Some(catch_up) = args.catch_up {
        updated.catch_up = catch_up.into();
    }
    if let Some(ref j) = args.jitter {
        updated.jitter_secs = parse_duration_secs(j)?;
    }
    if let Some(lp) = args.log_policy {
        updated.log_policy = lp.into();
    }
    updated.updated_at = now_utc;

    if args.dry_run {
        if json_output {
            print_json(&json!({
                "schema_version": CRON_JSON_SCHEMA_VERSION,
                "success": true,
                "command": "cron update",
                "dry_run": true,
                "job": job_to_json(&updated),
            }))?;
        } else {
            install_ui::done_untrusted(&format!("Dry run: would update `{}`", updated.name));
        }
        return Ok(());
    }

    let local_tz = TimeZone::system();
    let old_hints = compile_wake_hints(&existing_reg.jobs, &local_tz);
    let target_id = existing.id;
    let updated_clone = updated.clone();
    let (_, new_reg) = store
        .update_registry(now_utc, |reg| {
            let slot = reg
                .jobs
                .iter_mut()
                .find(|j| j.id == target_id)
                .ok_or_else(|| lpm_cron::CronError::JobNotFound {
                    name: args.name.clone(),
                })?;
            *slot = updated_clone;
            Ok(())
        })
        .map_err(cron_err_to_lpm)?;

    let new_hints = compile_wake_hints(&new_reg.jobs, &local_tz);
    if new_hints != old_hints {
        sync_os_dispatcher(root.root(), &new_hints)?;
    }

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron update",
            "dry_run": false,
            "job": job_to_json(&updated),
        }))?;
    } else {
        install_ui::done_untrusted(&format!("Updated cron job `{}`", updated.name));
    }

    Ok(())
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

    let existing_reg = store.load_registry().map_err(cron_err_to_lpm)?;
    let local_tz = TimeZone::system();
    let old_hints = compile_wake_hints(&existing_reg.jobs, &local_tz);

    let target_id = resolve_job(
        &existing_reg,
        &args.name,
        scope_filter.as_ref().map(|opt| opt.as_deref()),
        current_project.as_deref(),
    )
    .map_err(cron_err_to_lpm)?
    .id
    .clone();

    let (updated_job, new_reg) = store
        .update_registry(now_utc, |reg| {
            let slot = reg
                .jobs
                .iter_mut()
                .find(|j| j.id == target_id)
                .ok_or_else(|| lpm_cron::CronError::JobNotFound {
                    name: args.name.clone(),
                })?;
            slot.enabled = enabled;
            slot.updated_at = now_utc;
            Ok(slot.clone())
        })
        .map_err(cron_err_to_lpm)?;

    let new_hints = compile_wake_hints(&new_reg.jobs, &local_tz);
    if new_hints != old_hints {
        sync_os_dispatcher(root.root(), &new_hints)?;
    }

    let command = if enabled { "cron resume" } else { "cron pause" };
    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": command,
            "job": job_to_json(&updated_job),
        }))?;
    } else if enabled {
        install_ui::done_untrusted(&format!("Resumed cron job `{}`", updated_job.name));
    } else {
        install_ui::done_untrusted(&format!("Paused cron job `{}`", updated_job.name));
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

    for id in &remove_ids {
        let _ = std::fs::remove_file(store.runs_dir().join(format!("{id}.jsonl")));
        let _ = std::fs::remove_file(store.job_lock_path(id));
        let _ = std::fs::remove_dir_all(store.job_logs_dir(id));
    }

    let new_hints = compile_wake_hints(&new_reg.jobs, &local_tz);
    if new_hints != old_hints {
        sync_os_dispatcher(root.root(), &new_hints)?;
    }

    if json_output {
        let removed_json: Vec<Value> = targets.iter().map(job_to_json).collect();
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron remove",
            "count": removed_json.len(),
            "removed": removed_json,
        }))?;
    } else {
        for job in &targets {
            install_ui::done_untrusted(&format!("Removed cron job `{}` ({})", job.name, job.id));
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
    let record = execute_job(&store, root.root(), &job, now_utc, RunTrigger::Manual, follow)?;

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": !record.status.is_failure(),
            "command": "cron run",
            "job": job_to_json(&job),
            "run": run_record_to_json(&record),
        }))?;
    } else {
        install_ui::done_untrusted(&format!(
            "Job `{}` finished: {} ({}ms, exit={:?})",
            job.name,
            record.status.as_str(),
            record.duration_ms,
            record.exit_code
        ));
        if let Some(ref msg) = record.message {
            output::warn(msg);
        }
    }

    if record.status.is_failure() {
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

    let runs = read_recent_runs(&store.runs_dir(), &job.id, lpm_cron::MAX_RUN_HISTORY)
        .map_err(cron_err_to_lpm)?;
    let selected = match args.run.as_deref() {
        Some(run_id) => runs.iter().find(|r| r.run_id == run_id),
        None => runs.last(),
    };

    let Some(record) = selected else {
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
    };

    let log_content = if let Some(ref log_file) = record.log_file {
        let full_path = store.job_logs_dir(&job.id).join(log_file);
        match std::fs::read_to_string(&full_path) {
            Ok(text) => {
                if args.lines == 0 {
                    text
                } else {
                    let all_lines: Vec<&str> = text.lines().collect();
                    let start = all_lines.len().saturating_sub(args.lines);
                    let mut sliced = all_lines[start..].join("\n");
                    if !sliced.is_empty() {
                        sliced.push('\n');
                    }
                    sliced
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(LpmError::Io(error)),
        }
    } else {
        String::new()
    };

    if json_output {
        print_json(&json!({
            "schema_version": CRON_JSON_SCHEMA_VERSION,
            "success": true,
            "command": "cron logs",
            "job_id": job.id,
            "run": run_record_to_json(record),
            "content": log_content,
        }))?;
        return Ok(());
    }

    if log_content.is_empty() {
        install_ui::done_untrusted(&format!(
            "Run {} ({}) produced no captured log output.",
            record.run_id,
            record.status.as_str()
        ));
    } else {
        print!("{log_content}");
    }

    if args.follow
        && let Some(ref log_file) = record.log_file
    {
        follow_log_file(&store.job_logs_dir(&job.id).join(log_file))?;
    }

    Ok(())
}

pub(crate) fn cmd_next(args: CronNextArgs, json_output: bool) -> Result<(), LpmError> {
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
    println!(
        "Timezone: {}",
        tz.iana_name().unwrap_or("system local")
    );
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
    let hints = compile_wake_hints(&registry.jobs, &local_tz);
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

    let sync = sync_os_dispatcher(root.root(), &hints)?;
    let now_utc = current_utc_secs();
    let _ = store.update_registry(now_utc, |_| Ok(()));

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
        output::warn(warn);
    }

    Ok(())
}

/// Option C Vault-secret guard: require explicit interactive TTY confirmation
/// (refusing piped stdin and offering no `--yes` bypass) whenever an env
/// profile pulls secrets from LPM Vault.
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
        .map_err(|error| LpmError::Cron {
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
        .map_err(|e| LpmError::Cron {
            code: "cron.invalid_name",
            message: e.to_string(),
        })?;

    let schedule: String = cliclack::select("Schedule")
        .item("@hourly".to_string(), "Every hour (@hourly)", "0 * * * *")
        .item("@daily".to_string(), "Every day at midnight (@daily)", "0 0 * * *")
        .item(
            "0 9 * * MON-FRI".to_string(),
            "Weekdays at 09:00",
            "0 9 * * MON-FRI",
        )
        .item("@weekly".to_string(), "Every Sunday at midnight (@weekly)", "0 0 * * 0")
        .item("custom".to_string(), "Custom 5-field cron expression", "")
        .interact()
        .map_err(|e| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: e.to_string(),
        })?;

    let schedule = if schedule == "custom" {
        cliclack::input("Cron expression (min hour dom month dow)")
            .validate(|input: &String| CronExpr::parse(input).map(|_| ()).map_err(|e| e.to_string()))
            .interact()
            .map_err(|e| LpmError::Cron {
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
            .map_err(|e| LpmError::Cron {
                code: "cron.schedule_invalid",
                message: e.to_string(),
            })?;
        match kind {
            "script" => {
                let script_name: String = cliclack::input("Script name in package.json")
                    .interact()
                    .map_err(|e| LpmError::Cron {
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
                    .map_err(|e| LpmError::Cron {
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
                let program: String = cliclack::input("Program executable")
                    .interact()
                    .map_err(|e| LpmError::Cron {
                        code: "cron.schedule_invalid",
                        message: e.to_string(),
                    })?;
                CronTarget::Exec {
                    program,
                    args: Vec::new(),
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

fn follow_log_file(path: &Path) -> Result<(), LpmError> {
    use std::io::{Read, Seek, SeekFrom, Write};

    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(LpmError::Io(error)),
    };
    file.seek(SeekFrom::End(0)).map_err(LpmError::Io)?;
    let mut buf = [0u8; 4096];
    loop {
        match file.read(&mut buf) {
            Ok(0) => std::thread::sleep(std::time::Duration::from_millis(200)),
            Ok(n) => {
                std::io::stdout().write_all(&buf[..n]).map_err(LpmError::Io)?;
                std::io::stdout().flush().map_err(LpmError::Io)?;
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
}
