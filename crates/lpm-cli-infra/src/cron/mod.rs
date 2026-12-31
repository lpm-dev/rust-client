//! `lpm cron`: persistent, project-aware scheduled jobs backed by a single
//! per-user OS scheduler dispatcher (`dev.lpm.cron`, `lpm-cron.timer`, or
//! `\LPM Cron (<SID>)`).

mod ops;
pub mod platform;
mod runner;
pub mod tick;

use crate::cron_args::{
    CronAction, CronArgs, CronListArgs, InternalCronRunArgs, InternalCronTickArgs,
};
use lpm_common::{LpmError, LpmRoot};
use lpm_cron::{CronStore, RunTrigger, compile_wake_hints};

pub fn run(args: CronArgs, json_output: bool) -> Result<(), LpmError> {
    match args.action {
        None => ops::cmd_list(
            CronListArgs {
                project: false,
                global: false,
            },
            json_output,
        ),
        Some(CronAction::Add(a)) => ops::cmd_add(a, json_output),
        Some(CronAction::List(a)) => ops::cmd_list(a, json_output),
        Some(CronAction::Show(a)) => ops::cmd_show(a, json_output),
        Some(CronAction::Update(a)) => ops::cmd_update(a, json_output),
        Some(CronAction::Pause(a)) => ops::cmd_set_enabled(a, false, json_output),
        Some(CronAction::Resume(a)) => ops::cmd_set_enabled(a, true, json_output),
        Some(CronAction::Remove(a)) => ops::cmd_remove(a, json_output),
        Some(CronAction::Run(a)) => ops::cmd_run(a, json_output),
        Some(CronAction::Logs(a)) => ops::cmd_logs(a, json_output),
        Some(CronAction::Next(a)) => ops::cmd_next(a, json_output),
        Some(CronAction::Repair(a)) => ops::cmd_repair(a, json_output),
    }
}

pub fn run_internal_tick(args: InternalCronTickArgs) -> Result<(), LpmError> {
    let code = tick::run_tick_sync(&args.home, args.now);
    if code == 0 {
        Ok(())
    } else {
        Err(LpmError::ExitCode(code))
    }
}

pub fn run_internal_run(args: InternalCronRunArgs) -> Result<(), LpmError> {
    if let Some(script_name) = args.exec_script {
        let project_dir = args.project_dir.ok_or_else(|| LpmError::Cron {
            code: "cron.schedule_invalid",
            message: "missing --project-dir for internal cron script execution".to_string(),
        })?;
        let boundary = args.boundary.unwrap_or_else(|| project_dir.clone());
        return runner::execute_package_script_subprocess(
            &project_dir,
            &boundary,
            &script_name,
            args.filter.as_deref(),
            args.env.as_deref(),
            &args.script_args,
        );
    }

    let home = args.home.ok_or_else(|| LpmError::Cron {
        code: "cron.schedule_invalid",
        message: "missing --home for internal cron runner".to_string(),
    })?;

    if args.resync_dispatcher {
        let store = CronStore::new(&home);
        ops::with_cron_ops_lock(&store, || {
            let registry = store.load_registry().map_err(platform::cron_err_to_lpm)?;
            let local_tz = jiff::tz::TimeZone::system();
            let hints = compile_wake_hints(&registry.jobs, &local_tz);
            let _ = platform::sync_os_dispatcher_without_enable(&home, &hints);
            Ok(())
        })?;
        return Ok(());
    }

    let id = args.id.ok_or_else(|| LpmError::Cron {
        code: "cron.schedule_invalid",
        message: "missing --id for internal cron runner".to_string(),
    })?;
    let slot = args.slot.ok_or_else(|| LpmError::Cron {
        code: "cron.schedule_invalid",
        message: "missing --slot for internal cron runner".to_string(),
    })?;
    let trigger = match args.trigger.as_str() {
        "catch_up" => RunTrigger::CatchUp,
        "manual" => RunTrigger::Manual,
        _ => RunTrigger::Schedule,
    };
    let outcome = runner::execute_job_by_id(&home, &id, slot, trigger, false)?;
    if outcome.record.status == lpm_cron::RunStatus::Cancelled {
        Err(LpmError::ExitCode(128 + outcome.record.signal.unwrap_or(2)))
    } else if outcome.record.status.is_failure() {
        Err(LpmError::ExitCode(outcome.record.exit_code.unwrap_or(1)))
    } else {
        Ok(())
    }
}

/// Silently refresh the OS cron dispatcher executable path after a successful
/// `lpm self-update` when enabled cron jobs exist. Uses `preferred_exe`
/// captured prior to binary replacement so Linux `/proc/self/exe (deleted)`
/// paths are never written into OS manifests.
pub fn repair_dispatcher_after_self_update(preferred_exe: Option<&std::path::Path>) {
    let Ok(root) = LpmRoot::from_env() else {
        return;
    };
    let store = CronStore::new(root.root());
    let Ok(registry) = store.load_registry() else {
        return;
    };
    let local_tz = jiff::tz::TimeZone::system();
    let hints = compile_wake_hints(&registry.jobs, &local_tz);
    if !matches!(hints, lpm_cron::WakeHints::Empty) {
        let _ = platform::sync_os_dispatcher_with_exe_and_mode(
            root.root(),
            &hints,
            preferred_exe,
            platform::DispatcherSyncMode::SyncWithoutEnable,
        );
    }
}
