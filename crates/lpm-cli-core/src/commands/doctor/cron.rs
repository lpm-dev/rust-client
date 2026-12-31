//! `lpm doctor --all` diagnostics for scheduled cron jobs.

use super::check::Check;
use crate::commands::cron::platform::{inspect_os_dispatcher, resolve_stable_exe};
use crate::commands::cron::tick::current_utc_secs;
use crate::doctor_catalog;
use jiff::tz::TimeZone;
use lpm_common::LpmRoot;
use lpm_cron::{CronStore, JobHealthState, build_snapshot};

pub(super) fn check_cron_health() -> Vec<Check> {
    let Ok(root) = LpmRoot::from_env() else {
        return Vec::new();
    };
    let store = CronStore::new(root.root());
    let now_utc = current_utc_secs();
    let local_tz = TimeZone::system();
    let snapshot = match build_snapshot(&store, None, now_utc, &local_tz) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            return vec![Check::fail(
                &doctor_catalog::CRON_REGISTRY_CORRUPT,
                &format!(
                    "failed to read cron registry ({}): {error}",
                    store.jobs_path().display()
                ),
            )];
        }
    };

    let enabled_count = snapshot.jobs.iter().filter(|v| v.job.enabled).count();
    if snapshot.jobs.is_empty() {
        return Vec::new();
    }

    let mut checks = Vec::new();
    let inspection = inspect_os_dispatcher(root.root());

    if enabled_count > 0 {
        if !inspection.installed {
            let reason = if inspection.desktop_session_unavailable {
                format!(
                    "{enabled_count} enabled cron job(s), but the {} dispatcher requires a desktop login session (unavailable over headless SSH)",
                    inspection.backend.as_str()
                )
            } else if inspection.disabled {
                format!(
                    "{enabled_count} enabled cron job(s), but the {} dispatcher is disabled — run `lpm cron repair`",
                    inspection.backend.as_str()
                )
            } else {
                format!(
                    "{enabled_count} enabled cron job(s), but the {} dispatcher is not loaded — run `lpm cron repair`",
                    inspection.backend.as_str()
                )
            };
            checks.push(Check::fail(&doctor_catalog::CRON_ENTRY_MISSING, &reason));
        } else {
            let expected_exe = resolve_stable_exe(root.root()).ok();
            let stale = match (&inspection.registered_exe, &expected_exe) {
                (Some(reg), _) if !reg.is_file() => true,
                (Some(reg), Some(exp)) => {
                    let reg_c = std::fs::canonicalize(reg).unwrap_or_else(|_| reg.clone());
                    let exp_c = std::fs::canonicalize(exp).unwrap_or_else(|_| exp.clone());
                    reg_c != exp_c
                }
                _ => false,
            };
            if stale {
                checks.push(Check::warn(
                    &doctor_catalog::CRON_ENTRY_STALE_BINARY,
                    &format!(
                        "OS cron dispatcher points to {} — run `lpm cron repair`",
                        inspection.registered_exe.as_ref().map_or_else(
                            || "missing binary".to_string(),
                            |p| p.display().to_string()
                        )
                    ),
                ));
            } else if snapshot.dispatcher_stalled {
                checks.push(Check::warn(
                    &doctor_catalog::CRON_STALLED,
                    "OS cron dispatcher has not ticked on schedule — run `lpm cron repair`",
                ));
            } else {
                checks.push(Check::pass(
                    &doctor_catalog::CRON_DISPATCHER_HEALTHY,
                    &format!(
                        "{enabled_count} enabled job(s) scheduled via {}",
                        inspection.backend.as_str()
                    ),
                ));
            }
        }

        if inspection.linger_disabled {
            let user = std::env::var("USER").unwrap_or_else(|_| "$USER".to_string());
            checks.push(Check::warn(
                &doctor_catalog::CRON_LINGER_DISABLED,
                &format!(
                    "systemd user lingering is disabled; jobs stop on logout — run `loginctl enable-linger {user}`"
                ),
            ));
        }
    }

    let missing_projects: Vec<&str> = snapshot
        .jobs
        .iter()
        .filter(|v| v.state == JobHealthState::ProjectMissing)
        .map(|v| v.job.name.as_str())
        .collect();
    if !missing_projects.is_empty() {
        checks.push(Check::warn(
            &doctor_catalog::CRON_PROJECT_MISSING,
            &format!(
                "{} cron job(s) point to missing/replaced project directories: {}",
                missing_projects.len(),
                missing_projects.join(", ")
            ),
        ));
    }

    let failing_jobs: Vec<&str> = snapshot
        .jobs
        .iter()
        .filter(|v| v.state == JobHealthState::Failing)
        .map(|v| v.job.name.as_str())
        .collect();
    if !failing_jobs.is_empty() {
        checks.push(Check::warn(
            &doctor_catalog::CRON_JOB_FAILING,
            &format!(
                "{} cron job(s) failed on their last run: {} — inspect with `lpm cron logs <name>`",
                failing_jobs.len(),
                failing_jobs.join(", ")
            ),
        ));
    }

    checks
}
