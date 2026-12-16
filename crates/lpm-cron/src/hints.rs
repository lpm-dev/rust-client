use crate::{CronExpr, CronJob};
use jiff::tz::TimeZone;

/// Maximum individual calendar triggers emitted to OS schedulers.
/// Windows Task Scheduler enforces a hard limit of 48 triggers per task.
pub const MAX_WAKE_TRIGGERS: usize = 48;

/// Compiled OS-scheduler wake schedule that is guaranteed to be a superset of
/// every enabled job's fire instants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeHints {
    /// No enabled jobs exist; the OS dispatcher entry can be removed.
    Empty,
    /// Fire daily at each sorted unique `(hour, minute)` pair in local time.
    DailyPairs(Vec<(u8, u8)>),
    /// Fire every hour at each sorted unique `minute` in local time.
    HourlyMinutes(Vec<u8>),
    /// Fire once every minute.
    EveryMinute,
}

impl WakeHints {
    /// Expected upper-bound interval (in seconds) between consecutive wakes,
    /// used by `lpm doctor` and `lpm cron list` to detect a stalled dispatcher.
    pub fn max_expected_gap_secs(&self) -> Option<i64> {
        match self {
            Self::Empty => None,
            Self::EveryMinute => Some(60),
            Self::HourlyMinutes(mins) => {
                if mins.is_empty() {
                    return None;
                }
                let mut max_gap = 0i64;
                for window in mins.windows(2) {
                    max_gap = max_gap.max(i64::from(window[1] - window[0]) * 60);
                }
                let wrap = (60 - i64::from(*mins.last().unwrap()) + i64::from(mins[0])) * 60;
                Some(max_gap.max(wrap))
            }
            Self::DailyPairs(pairs) => {
                if pairs.is_empty() {
                    return None;
                }
                let mins_of_day: Vec<i64> = pairs
                    .iter()
                    .map(|&(h, m)| i64::from(h) * 60 + i64::from(m))
                    .collect();
                let mut max_gap = 0i64;
                for window in mins_of_day.windows(2) {
                    max_gap = max_gap.max((window[1] - window[0]) * 60);
                }
                let wrap = (24 * 60 - *mins_of_day.last().unwrap() + mins_of_day[0]) * 60;
                Some(max_gap.max(wrap))
            }
        }
    }

    /// Returns whether a local `(hour, minute)` is covered by these wake hints.
    pub fn covers_local(&self, hour: u8, minute: u8) -> bool {
        match self {
            Self::Empty => false,
            Self::EveryMinute => true,
            Self::HourlyMinutes(mins) => mins.binary_search(&minute).is_ok(),
            Self::DailyPairs(pairs) => pairs.binary_search(&(hour, minute)).is_ok(),
        }
    }
}

/// Compile wake hints for all enabled jobs.
///
/// Any enabled job specifying an explicit timezone forces
/// [`WakeHints::EveryMinute`] so machine timezone travel, DST shifts, or
/// non-integer-hour offsets (e.g., `Asia/Kolkata`) can never cause a missed
/// fire. For local-timezone jobs, spring-forward DST gap hours also add their
/// shifted post-gap hour so OS schedulers that skip nonexistent wall-clock
/// times still wake at the shifted instant.
pub fn compile_wake_hints(jobs: &[CronJob], local_tz: &TimeZone) -> WakeHints {
    let mut minute_mask = 0u64;
    let mut hour_mask = 0u32;
    let mut has_enabled = false;
    let mut force_every_minute = false;

    for job in jobs.iter().filter(|job| job.enabled) {
        has_enabled = true;

        if job.tz.is_some() {
            force_every_minute = true;
            break;
        }

        let Ok(expr) = CronExpr::parse(&job.schedule) else {
            force_every_minute = true;
            break;
        };
        minute_mask |= expr.minutes_mask();
        hour_mask |= expr.hours_mask();
    }

    if !has_enabled {
        return WakeHints::Empty;
    }
    if force_every_minute {
        return WakeHints::EveryMinute;
    }

    // Cover spring-forward DST gap shifts in `local_tz`: if a local job targets
    // an hour that gets skipped on spring-forward day, add the shifted post-gap
    // hour so launchd/systemd/Task Scheduler wake at the shifted instant too.
    hour_mask = expand_spring_forward_hours(hour_mask, local_tz);

    let minutes: Vec<u8> = (0..60u8)
        .filter(|m| (minute_mask & (1u64 << m)) != 0)
        .collect();
    let hours: Vec<u8> = (0..24u8)
        .filter(|h| (hour_mask & (1u32 << h)) != 0)
        .collect();

    if minutes.len().saturating_mul(hours.len()) <= MAX_WAKE_TRIGGERS {
        let mut pairs = Vec::with_capacity(minutes.len() * hours.len());
        for &h in &hours {
            for &m in &minutes {
                pairs.push((h, m));
            }
        }
        return WakeHints::DailyPairs(pairs);
    }

    if minutes.len() <= MAX_WAKE_TRIGGERS {
        return WakeHints::HourlyMinutes(minutes);
    }

    WakeHints::EveryMinute
}

fn expand_spring_forward_hours(mut hour_mask: u32, local_tz: &TimeZone) -> u32 {
    let now = jiff::Timestamp::now();
    let horizon_secs = now.as_second().saturating_add(400 * 86_400);
    let mut added = 0u32;

    for transition in local_tz.following(now).take(8) {
        let ts = transition.timestamp();
        if ts.as_second() > horizon_secs {
            break;
        }
        let before_ts = ts
            .checked_sub(jiff::Span::new().seconds(1))
            .unwrap_or(ts);
        let prev_offset = local_tz.to_offset(before_ts);
        let delta_secs = transition.offset().seconds() - prev_offset.seconds();
        if delta_secs > 0 {
            let before_local = before_ts.to_zoned_datetime(local_tz.clone());
            let gap_start_hour = ((before_local.hour() as u8) + 1) % 24;
            let shift_hours = ((delta_secs + 3599) / 3600).clamp(1, 3) as u8;
            for offset in 0..shift_hours {
                let gap_hour = (gap_start_hour + offset) % 24;
                if (hour_mask & (1u32 << gap_hour)) != 0 {
                    let shifted_hour = (gap_hour + shift_hours) % 24;
                    added |= 1u32 << shifted_hour;
                }
            }
        }
    }

    hour_mask |= added;
    hour_mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{CronJob, CronTarget, JobScope};

    fn test_job(name: &str, schedule: &str, tz: Option<&str>, enabled: bool) -> CronJob {
        let mut job = CronJob::new(
            name.to_string(),
            JobScope::Global,
            schedule.to_string(),
            tz.map(str::to_string),
            CronTarget::Lpm {
                args: vec!["audit".to_string()],
            },
            1_700_000_000,
        )
        .unwrap();
        job.enabled = enabled;
        job
    }

    #[test]
    fn empty_or_all_disabled_jobs_produce_empty_hints() {
        let tz = TimeZone::UTC;
        assert_eq!(compile_wake_hints(&[], &tz), WakeHints::Empty);
        let disabled = vec![test_job("a", "0 2 * * *", None, false)];
        assert_eq!(compile_wake_hints(&disabled, &tz), WakeHints::Empty);
    }

    #[test]
    fn compact_schedules_compile_to_daily_pairs() {
        let tz = TimeZone::UTC;
        let jobs = vec![
            test_job("a", "30 2 * * MON", None, true),
            test_job("b", "0 9,17 * * *", None, true),
        ];
        assert_eq!(
            compile_wake_hints(&jobs, &tz),
            WakeHints::DailyPairs(vec![(2, 0), (2, 30), (9, 0), (9, 30), (17, 0), (17, 30)])
        );
    }

    #[test]
    fn every_five_minutes_falls_back_to_hourly_minutes_within_cap() {
        let tz = TimeZone::UTC;
        let jobs = vec![test_job("a", "*/5 * * * *", None, true)];
        let hints = compile_wake_hints(&jobs, &tz);
        assert_eq!(
            hints,
            WakeHints::HourlyMinutes(vec![0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55])
        );
        assert_eq!(hints.max_expected_gap_secs(), Some(300));
    }

    #[test]
    fn non_local_timezone_forces_every_minute_for_soundness() {
        let tz = TimeZone::UTC;
        let jobs = vec![test_job("a", "30 2 * * *", Some("Asia/Kolkata"), true)];
        assert_eq!(compile_wake_hints(&jobs, &tz), WakeHints::EveryMinute);
    }

    #[test]
    fn explicit_timezone_matching_local_still_forces_every_minute_for_travel_safety() {
        let tz = TimeZone::get("America/New_York").unwrap();
        let jobs = vec![test_job("a", "30 2 * * *", Some("America/New_York"), true)];
        assert_eq!(compile_wake_hints(&jobs, &tz), WakeHints::EveryMinute);
    }

    #[test]
    fn spring_forward_dst_gap_hour_adds_shifted_wake_hint() {
        let tz = TimeZone::get("America/New_York").unwrap();
        let jobs = vec![test_job("a", "30 2 * * *", None, true)];
        let hints = compile_wake_hints(&jobs, &tz);
        assert!(hints.covers_local(2, 30));
        assert!(hints.covers_local(3, 30));
    }

    #[test]
    fn compiled_hints_always_cover_every_matching_hour_and_minute() {
        let tz = TimeZone::UTC;
        let exprs = [
            "30 2 * * MON",
            "*/15 8-18 * * MON-FRI",
            "0,20,40 * * * *",
            "5 0 1 1 *",
        ];
        let jobs: Vec<CronJob> = exprs
            .iter()
            .enumerate()
            .map(|(i, e)| test_job(&format!("job{i}"), e, None, true))
            .collect();
        let hints = compile_wake_hints(&jobs, &tz);
        for e in exprs {
            let parsed = CronExpr::parse(e).unwrap();
            for h in 0..24u8 {
                for m in 0..60u8 {
                    if parsed.matches_hour(h) && parsed.matches_minute(m) {
                        assert!(
                            hints.covers_local(h, m),
                            "hints {hints:?} missed ({h:02}:{m:02}) for `{e}`"
                        );
                    }
                }
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn wake_hints_always_cover_every_matching_local_minute_for_random_schedules(
            min_step in 1u8..=30,
            hour_start in 0u8..=12,
            hour_span in 0u8..=11,
            dow in 0u8..=6,
        ) {
            let hour_end = (hour_start + hour_span).min(23);
            let expr_str = format!("*/{min_step} {hour_start}-{hour_end} * * {dow}");
            let expr = CronExpr::parse(&expr_str).unwrap();
            let job = test_job("prop", &expr_str, None, true);
            let hints = compile_wake_hints(&[job], &TimeZone::UTC);
            for h in 0..24u8 {
                for m in 0..60u8 {
                    if expr.matches_hour(h) && expr.matches_minute(m) {
                        proptest::prop_assert!(hints.covers_local(h, m));
                    }
                }
            }
        }
    }
}
