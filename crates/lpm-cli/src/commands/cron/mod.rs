//! `lpm cron`: persistent, project-aware scheduled jobs backed by a single
//! per-user OS scheduler dispatcher (`dev.lpm.cron`, `lpm-cron.timer`, or
//! `\LPM Cron (<SID>)`).

pub(crate) mod ops;
pub(crate) mod platform;
pub(crate) mod runner;
pub(crate) mod tick;

use crate::cli::args::cron::{
    CronAction, CronArgs, CronListArgs, InternalCronRunArgs, InternalCronTickArgs,
};
use lpm_common::{LpmError, LpmRoot};
use lpm_cron::{CronStore, RunTrigger, compile_wake_hints};

pub(crate) fn run(args: CronArgs, json_output: bool) -> Result<(), LpmError> {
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

pub(crate) fn run_internal_tick(args: InternalCronTickArgs) -> Result<(), LpmError> {
    let code = tick::run_tick_sync(&args.home, args.now);
    if code == 0 {
        Ok(())
    } else {
        Err(LpmError::ExitCode(code))
    }
}

pub(crate) fn run_internal_run(args: InternalCronRunArgs) -> Result<(), LpmError> {
    let trigger = match args.trigger.as_str() {
        "catch_up" => RunTrigger::CatchUp,
        "manual" => RunTrigger::Manual,
        _ => RunTrigger::Schedule,
    };
    let record = runner::execute_job_by_id(&args.home, &args.id, args.slot, trigger, false)?;
    if record.status.is_failure() {
        Err(LpmError::ExitCode(record.exit_code.unwrap_or(1)))
    } else {
        Ok(())
    }
}

/// Silently refresh the OS cron dispatcher executable path after a successful
/// `lpm self-update` when enabled cron jobs exist. Uses `preferred_exe`
/// captured prior to binary replacement so Linux `/proc/self/exe (deleted)`
/// paths are never written into OS manifests.
pub(crate) fn repair_dispatcher_after_self_update(preferred_exe: Option<&std::path::Path>) {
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
        let _ = platform::sync_os_dispatcher_with_exe(root.root(), &hints, preferred_exe);
    }
}
