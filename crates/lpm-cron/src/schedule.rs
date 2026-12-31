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
/// - Spring-forward gaps: a scheduled local time inside the skipped interval is
///   shifted forward by the gap duration (for example, 02:30 becomes 03:30 in a
///   1-hour jump) and fires once.
/// - Fall-back overlaps: a scheduled local time occurring twice fires once, at
///   the first (earlier-offset) occurrence.
pub fn next_fire_after(expr: &CronExpr, after: Timestamp, tz: &TimeZone) -> Option<ZonedDateTime> {
    let start_zoned = after.to_zoned_datetime(tz.clone());
    let min_instant = Timestamp::from_second(after.as_second() + 1).ok()?;
    let start_date = start_zoned.date();
    let start_hour = start_zoned.hour() as u8;
    // Only scan yesterday if we are close to midnight so a cross-midnight DST
    // transition or fold cannot be missed.
    let search_start_date = if start_hour < 3 {
        start_date.yesterday().unwrap_or(start_date)
    } else {
        start_date
    };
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

        let min_hour = if date == start_date {
            start_hour.saturating_sub(2)
        } else {
            0
        };
        let mut found_hour_today: Option<u8> = None;

        for hour in min_hour..24u8 {
            if let Some(fh) = found_hour_today
                && hour > fh.saturating_add(2)
            {
                break;
            }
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
                        None => {
                            best = Some(candidate);
                            found_hour_today.get_or_insert(hour);
                        }
                        Some(current) if candidate.timestamp() < current.timestamp() => {
                            best = Some(candidate);
                            found_hour_today.get_or_insert(hour);
                        }
                        _ => {}
                    }
                    // Keep scanning remaining minutes in this hour: during a
                    // sub-hour spring-forward gap (e.g. a 30-minute jump), an
                    // earlier civil minute shifted past the gap can map to a
                    // later instant than a valid minute later in the same hour.
                }
            }
        }

        if let Some(ref found) = best {
            // Real DST offsets shift by at most 2 hours, so a candidate before
            // 22:00 on `date` cannot be beaten by any civil time on `date + 1`.
            if date > found.date() || (date == found.date() && found.hour() < 22) {
                return best;
            }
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

    let end_zoned = end_inclusive.to_zoned_datetime(tz.clone());
    let start_zoned = effective_start.to_zoned_datetime(tz.clone());
    let end_date = end_zoned.date();
    let end_hour = end_zoned.hour() as u8;
    let search_end_date = if end_hour >= 21 {
        end_date.tomorrow().unwrap_or(end_date)
    } else {
        end_date
    };
    let search_min_date = start_zoned.date().yesterday().unwrap_or(start_zoned.date());

    let mut date = search_end_date;
    let mut best: Option<ZonedDateTime> = None;

    while date >= search_min_date {
        let month = date.month() as u8;
        if !expr.matches_month(month) {
            date = prev_month_last(date)?;
            continue;
        }

        let dom = date.day() as u8;
        let dow = date.weekday().to_sunday_zero_offset() as u8;
        if !expr.matches_day(dom, dow) {
            let Ok(prev) = date.yesterday() else {
                break;
            };
            date = prev;
            continue;
        }

        let max_hour = if date == end_date {
            end_hour.saturating_add(2).min(23)
        } else {
            23
        };
        let mut found_hour_today: Option<u8> = None;

        for hour in (0..=max_hour).rev() {
            if let Some(fh) = found_hour_today
                && hour.saturating_add(2) < fh
            {
                break;
            }
            if !expr.matches_hour(hour) {
                continue;
            }
            for minute in (0..60u8).rev() {
                if !expr.matches_minute(minute) {
                    continue;
                }
                let civil = date.at(hour as i8, minute as i8, 0, 0);
                let Ok(candidate) = civil.to_zoned_datetime(tz.clone()) else {
                    continue;
                };
                let ts = candidate.timestamp();
                if ts <= end_inclusive && ts > effective_start {
                    match &best {
                        None => {
                            best = Some(candidate);
                            found_hour_today.get_or_insert(hour);
                        }
                        Some(current) if ts > current.timestamp() => {
                            best = Some(candidate);
                            found_hour_today.get_or_insert(hour);
                        }
                        _ => {}
                    }
                    // Keep scanning remaining minutes in this hour for the same
                    // sub-hour DST gap reason as `next_fire_after`.
                }
            }
        }

        if let Some(ref found) = best
            && (date < found.date() || (date == found.date() && found.hour() >= 2))
        {
            return best;
        }

        let Ok(prev) = date.yesterday() else {
            break;
        };
        date = prev;
    }

    best
}

fn prev_month_last(date: Date) -> Option<Date> {
    let first = Date::new(date.year(), date.month(), 1).ok()?;
    first.yesterday().ok()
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
        assert_eq!(
            next.to_string(),
            "2026-06-15T09:30:00-04:00[America/New_York]"
        );
    }

    #[test]
    fn spring_forward_gap_fires_once_at_first_valid_instant() {
        // America/New_York springs forward on 2026-03-08 at 02:00 -> 03:00 EDT.
        let expr = CronExpr::parse("30 2 * * *").unwrap();
        let tz = TimeZone::get("America/New_York").unwrap();
        let after: Timestamp = "2026-03-08T06:00:00Z".parse().unwrap(); // 01:00 EST
        let next = next_fire_after(&expr, after, &tz).unwrap();
        // 02:30 doesn't exist; Compatible shifts +1h to 03:30 EDT (07:30Z).
        assert_eq!(
            next.timestamp(),
            "2026-03-08T07:30:00Z".parse::<Timestamp>().unwrap()
        );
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
        assert_eq!(
            first.to_string(),
            "2026-11-01T01:30:00-04:00[America/New_York]"
        );

        // The second 01:30 (-05:00) must NOT fire again; next fire is Nov 2.
        let second = next_fire_after(&expr, first.timestamp(), &tz).unwrap();
        assert_eq!(
            second.to_string(),
            "2026-11-02T01:30:00-05:00[America/New_York]"
        );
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

    #[test]
    fn latest_fire_in_returns_true_latest_slot_even_beyond_max_fires_cap() {
        let expr = CronExpr::parse("* * * * *").unwrap();
        let tz = TimeZone::UTC;
        // 48 hours = 2,880 minutely fires (> MAX_FIRES_IN_WINDOW = 2048).
        let start: Timestamp = "2026-06-15T00:00:00Z".parse().unwrap();
        let end: Timestamp = "2026-06-17T00:00:00Z".parse().unwrap();
        let latest = latest_fire_in(&expr, start, end, 48 * 3600, &tz).unwrap();
        assert_eq!(latest.timestamp(), end);
    }

    #[test]
    fn half_hour_clock_change_keeps_the_later_minute() {
        // Australia/Lord_Howe springs forward by 30 minutes on 2027-10-03 at 02:00 -> 02:30.
        // Civil 02:15 shifts +30m to 02:45+11:00, while civil 02:30 is valid at 02:30+11:00
        // (15 minutes earlier than 02:45+11:00). Both must fire in chronological order.
        let expr = CronExpr::parse("15,30 2 3 10 *").unwrap();
        let tz = TimeZone::get("Australia/Lord_Howe").unwrap();
        let after: Timestamp = "2027-10-02T15:00:00Z".parse().unwrap(); // 2027-10-03 01:30+10:30
        let fires = next_n_fires(&expr, after, &tz, 2);
        assert_eq!(fires.len(), 2);
        assert_eq!(
            fires[0].to_string(),
            "2027-10-03T02:30:00+11:00[Australia/Lord_Howe]"
        );
        assert_eq!(
            fires[1].to_string(),
            "2027-10-03T02:45:00+11:00[Australia/Lord_Howe]"
        );

        let window_end = "2027-10-02T15:35:00Z".parse::<Timestamp>().unwrap(); // 02:35+11:00
        let latest = latest_fire_in(&expr, after, window_end, 3600, &tz).unwrap();
        assert_eq!(
            latest.to_string(),
            "2027-10-03T02:30:00+11:00[Australia/Lord_Howe]"
        );
    }
}
