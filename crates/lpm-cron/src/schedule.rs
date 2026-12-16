use crate::{CronError, CronExpr};
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Span, Timestamp, ZonedDateTime};

/// Maximum number of years searched forward when finding the next occurrence
/// (covers leap-year schedules like `0 0 29 2 *` across century boundaries).
const MAX_SEARCH_YEARS: i16 = 8;

/// Maximum fire slots returned by [`fires_in`] to bound work after long sleep.
pub const MAX_FIRES_IN_WINDOW: usize = 2048;

/// Resolve an optional IANA timezone name, defaulting to the machine's local
/// timezone when `None`.
pub fn resolve_timezone(tz: Option<&str>) -> Result<TimeZone, CronError> {
    match tz {
        None => Ok(TimeZone::system()),
        Some(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CronError::TimezoneInvalid {
                    tz: name.to_string(),
                    reason: "timezone name cannot be empty".to_string(),
                });
            }
            TimeZone::get(trimmed).map_err(|error| CronError::TimezoneInvalid {
                tz: name.to_string(),
                reason: error.to_string(),
            })
        }
    }
}

/// Return the next instant strictly after `after` matching `expr` in `tz`.
///
/// DST rules (matching `jiff`'s `Disambiguation::Compatible`):
/// - Spring-forward gaps: a scheduled local time inside the skipped hour fires
///   once at the first valid instant after the gap.
/// - Fall-back overlaps: a scheduled local time occurring twice fires once, at
///   the first (earlier-offset) occurrence.
pub fn next_fire_after(expr: &CronExpr, after: Timestamp, tz: &TimeZone) -> Option<ZonedDateTime> {
    let start_zoned = after.to_zoned_datetime(tz.clone());
    // Move to the start of the next local minute so we are strictly after `after`.
    // When evaluating during a fall-back fold we step one minute in UTC space first
    // and then examine civil dates starting from the day before to guarantee we
    // never skip a gap-shifted occurrence.
    let min_instant = Timestamp::from_second(after.as_second() + 1).ok()?;
    let search_start_date = start_zoned.date().yesterday().unwrap_or(start_zoned.date());
    let max_year = start_zoned.year().saturating_add(MAX_SEARCH_YEARS);

    let mut date = search_start_date;
    let mut best: Option<ZonedDateTime> = None;

    while date.year() <= max_year {
        let month = date.month() as u8;
        if !expr.matches_month(month) {
            date = next_month_first(date)?;
            continue;
        }

        let dom = date.day() as u8;
        let dow = date.weekday().to_sunday_zero_offset() as u8;
        if !expr.matches_day(dom, dow) {
            date = date.tomorrow().ok()?;
            continue;
        }

        for hour in 0..24u8 {
            if !expr.matches_hour(hour) {
                continue;
            }
            for minute in 0..60u8 {
                if !expr.matches_minute(minute) {
                    continue;
                }
                let civil = date.at(hour as i8, minute as i8, 0, 0);
                let Ok(candidate) = civil.to_zoned_datetime(tz.clone()) else {
                    continue;
                };
                if candidate.timestamp() >= min_instant {
                    match &best {
                        None => best = Some(candidate),
                        Some(current) if candidate.timestamp() < current.timestamp() => {
                            best = Some(candidate);
                        }
                        _ => {}
                    }
                }
            }
        }

        // Once we have a candidate strictly on or before `date` and we've moved
        // past `date + 1 day`, no later civil date can produce an earlier UTC
        // instant (timezone offsets are bounded within ±26h).
        if let Some(ref found) = best
            && date > found.date()
        {
            return best;
        }

        date = date.tomorrow().ok()?;
    }

    best
}

/// Return up to `count` upcoming fire times strictly after `after`.
pub fn next_n_fires(
    expr: &CronExpr,
    after: Timestamp,
    tz: &TimeZone,
    count: usize,
) -> Vec<ZonedDateTime> {
    let mut results = Vec::with_capacity(count);
    let mut cursor = after;
    for _ in 0..count {
        let Some(next) = next_fire_after(expr, cursor, tz) else {
            break;
        };
        cursor = next.timestamp();
        results.push(next);
    }
    results
}

/// Return all fire instants in `(start_exclusive, end_inclusive]`, bounded by
/// [`MAX_FIRES_IN_WINDOW`].
pub fn fires_in(
    expr: &CronExpr,
    start_exclusive: Timestamp,
    end_inclusive: Timestamp,
    tz: &TimeZone,
) -> Vec<ZonedDateTime> {
    if end_inclusive <= start_exclusive {
        return Vec::new();
    }
    let mut results = Vec::new();
    let mut cursor = start_exclusive;
    while results.len() < MAX_FIRES_IN_WINDOW {
        let Some(next) = next_fire_after(expr, cursor, tz) else {
            break;
        };
        if next.timestamp() > end_inclusive {
            break;
        }
        cursor = next.timestamp();
        results.push(next);
    }
    results
}

/// Return only the latest scheduled fire instant in `(start_exclusive, end_inclusive]`,
/// capped to look back at most `max_catch_up_secs` from `end_inclusive`.
pub fn latest_fire_in(
    expr: &CronExpr,
    start_exclusive: Timestamp,
    end_inclusive: Timestamp,
    max_catch_up_secs: i64,
    tz: &TimeZone,
) -> Option<ZonedDateTime> {
    if end_inclusive <= start_exclusive {
        return None;
    }
    let floor = end_inclusive
        .checked_sub(Span::new().seconds(max_catch_up_secs.max(0)))
        .unwrap_or(start_exclusive);
    let effective_start = if floor > start_exclusive {
        floor
    } else {
        start_exclusive
    };
    let mut latest = None;
    let mut cursor = effective_start;
    let mut seen = 0usize;
    while seen < MAX_FIRES_IN_WINDOW {
        let Some(next) = next_fire_after(expr, cursor, tz) else {
            break;
        };
        if next.timestamp() > end_inclusive {
            break;
        }
        cursor = next.timestamp();
        latest = Some(next);
        seen += 1;
    }
    latest
}

fn next_month_first(date: Date) -> Option<Date> {
    if date.month() == 12 {
        Date::new(date.year().checked_add(1)?, 1, 1).ok()
    } else {
        Date::new(date.year(), date.month() + 1, 1).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_fire_respects_timezone_and_utc_offset() {
        let expr = CronExpr::parse("30 9 * * MON-FRI").unwrap();
        let tz = TimeZone::get("America/New_York").unwrap();
        // Monday 2026-06-15 13:00:00Z is 09:00:00 EDT.
        let after: Timestamp = "2026-06-15T13:00:00Z".parse().unwrap();
        let next = next_fire_after(&expr, after, &tz).unwrap();
        assert_eq!(next.to_string(), "2026-06-15T09:30:00-04:00[America/New_York]");
    }

    #[test]
    fn spring_forward_gap_fires_once_at_first_valid_instant() {
        // America/New_York springs forward on 2026-03-08 at 02:00 -> 03:00 EDT.
        let expr = CronExpr::parse("30 2 * * *").unwrap();
        let tz = TimeZone::get("America/New_York").unwrap();
        let after: Timestamp = "2026-03-08T06:00:00Z".parse().unwrap(); // 01:00 EST
        let next = next_fire_after(&expr, after, &tz).unwrap();
        // 02:30 doesn't exist; Compatible shifts +1h to 03:30 EDT (07:30Z).
        assert_eq!(next.timestamp(), "2026-03-08T07:30:00Z".parse::<Timestamp>().unwrap());
        let after_next = next_fire_after(&expr, next.timestamp(), &tz).unwrap();
        assert_eq!(after_next.date(), Date::constant(2026, 3, 9));
    }

    #[test]
    fn fall_back_ambiguous_hour_fires_only_once_at_first_occurrence() {
        // America/New_York falls back on 2026-11-01 at 02:00 EDT -> 01:00 EST.
        let expr = CronExpr::parse("30 1 * * *").unwrap();
        let tz = TimeZone::get("America/New_York").unwrap();
        let after: Timestamp = "2026-11-01T04:00:00Z".parse().unwrap(); // 00:00 EDT
        let first = next_fire_after(&expr, after, &tz).unwrap();
        assert_eq!(first.to_string(), "2026-11-01T01:30:00-04:00[America/New_York]");

        // The second 01:30 (-05:00) must NOT fire again; next fire is Nov 2.
        let second = next_fire_after(&expr, first.timestamp(), &tz).unwrap();
        assert_eq!(second.to_string(), "2026-11-02T01:30:00-05:00[America/New_York]");
    }

    #[test]
    fn leap_day_schedule_finds_next_leap_year() {
        let expr = CronExpr::parse("0 0 29 2 *").unwrap();
        let tz = TimeZone::UTC;
        let after: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let next = next_fire_after(&expr, after, &tz).unwrap();
        assert_eq!(next.date(), Date::constant(2028, 2, 29));
    }

    #[test]
    fn fires_in_returns_half_open_interval_slots() {
        let expr = CronExpr::parse("*/15 * * * *").unwrap();
        let tz = TimeZone::UTC;
        let start: Timestamp = "2026-06-15T10:00:00Z".parse().unwrap();
        let end: Timestamp = "2026-06-15T11:00:00Z".parse().unwrap();
        let fires = fires_in(&expr, start, end, &tz);
        let stamps: Vec<String> = fires.iter().map(|z| z.timestamp().to_string()).collect();
        assert_eq!(
            stamps,
            vec![
                "2026-06-15T10:15:00Z",
                "2026-06-15T10:30:00Z",
                "2026-06-15T10:45:00Z",
                "2026-06-15T11:00:00Z",
            ]
        );
    }
}
