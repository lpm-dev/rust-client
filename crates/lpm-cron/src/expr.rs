use crate::CronError;
use std::fmt;
use std::str::FromStr;

/// Parsed 5-field Vixie/Bun-compatible cron expression stored as compact bitsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    raw: String,
    /// Bits 0..=59.
    minutes: u64,
    /// Bits 0..=23.
    hours: u32,
    /// Bits 1..=31.
    days_of_month: u32,
    /// Bits 1..=12.
    months: u16,
    /// Bits 0..=6 (0 = Sunday, 6 = Saturday).
    days_of_week: u8,
    dom_is_wildcard: bool,
    dow_is_wildcard: bool,
}

impl CronExpr {
    /// Parse a 5-field cron expression or a standard `@` alias (`@hourly`,
    /// `@daily`, `@midnight`, `@weekly`, `@monthly`, `@yearly`, `@annually`).
    pub fn parse(input: &str) -> Result<Self, CronError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(invalid(input, "expression cannot be empty"));
        }

        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            s if s.starts_with('@') => {
                return Err(invalid(
                    input,
                    "unsupported alias; supported aliases are @hourly, @daily, @midnight, @weekly, @monthly, @yearly, @annually",
                ));
            }
            _ => trimmed,
        };

        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(invalid(
                input,
                &format!(
                    "expected 5 fields (minute hour day-of-month month day-of-week), found {}",
                    fields.len()
                ),
            ));
        }

        let minutes = parse_field(input, fields[0], 0, 59, FieldKind::Minute)?;
        let hours = parse_field(input, fields[1], 0, 23, FieldKind::Hour)? as u32;
        let dom_is_wildcard = fields[2].starts_with('*');
        let days_of_month = parse_field(input, fields[2], 1, 31, FieldKind::DayOfMonth)? as u32;
        let months = parse_field(input, fields[3], 1, 12, FieldKind::Month)? as u16;
        let dow_is_wildcard = fields[4].starts_with('*');
        let days_of_week = parse_field(input, fields[4], 0, 7, FieldKind::DayOfWeek)? as u8;

        if dow_is_wildcard && !has_any_valid_dom_in_months(days_of_month, months) {
            return Err(invalid(
                input,
                "selected day-of-month never occurs in any selected month",
            ));
        }

        Ok(Self {
            raw: trimmed.to_string(),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            dom_is_wildcard,
            dow_is_wildcard,
        })
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn minutes_mask(&self) -> u64 {
        self.minutes
    }

    pub fn hours_mask(&self) -> u32 {
        self.hours
    }

    pub fn days_of_month_mask(&self) -> u32 {
        self.days_of_month
    }

    pub fn months_mask(&self) -> u16 {
        self.months
    }

    pub fn days_of_week_mask(&self) -> u8 {
        self.days_of_week
    }

    pub fn matches_minute(&self, minute: u8) -> bool {
        minute < 60 && (self.minutes & (1u64 << minute)) != 0
    }

    pub fn matches_hour(&self, hour: u8) -> bool {
        hour < 24 && (self.hours & (1u32 << hour)) != 0
    }

    pub fn matches_month(&self, month: u8) -> bool {
        (1..=12).contains(&month) && (self.months & (1u16 << month)) != 0
    }

    /// Standard Vixie cron day matching: when both day-of-month and
    /// day-of-week are restricted (neither is `*`), a date matches if EITHER
    /// matches. When at least one is `*`, both must match.
    pub fn matches_day(&self, day_of_month: u8, sunday_zero_dow: u8) -> bool {
        let dom_match =
            (1..=31).contains(&day_of_month) && (self.days_of_month & (1u32 << day_of_month)) != 0;
        let dow_match = sunday_zero_dow < 7 && (self.days_of_week & (1u8 << sunday_zero_dow)) != 0;
        if !self.dom_is_wildcard && !self.dow_is_wildcard {
            dom_match || dow_match
        } else {
            dom_match && dow_match
        }
    }

    pub fn matches_parts(
        &self,
        month: u8,
        day_of_month: u8,
        sunday_zero_dow: u8,
        hour: u8,
        minute: u8,
    ) -> bool {
        self.matches_month(month)
            && self.matches_day(day_of_month, sunday_zero_dow)
            && self.matches_hour(hour)
            && self.matches_minute(minute)
    }

    /// Human-readable English summary of common cron schedules, falling back
    /// to the normalized expression for complex combinations.
    pub fn describe(&self) -> String {
        const ALL_DOM_MASK: u32 = !1u32;
        const ALL_DOW_MASK: u8 = (1u8 << 7) - 1;

        let all_minutes = self.minutes == ((1u64 << 60) - 1);
        let all_hours = self.hours == ((1u32 << 24) - 1);
        let all_months = self.months == (((1u16 << 13) - 1) & !1u16);
        let all_dom = self.days_of_month == ALL_DOM_MASK;
        let all_dow = self.days_of_week == ALL_DOW_MASK;
        let all_days = all_dom && all_dow;

        if all_minutes && all_hours && all_months && all_days {
            return "Every minute".to_string();
        }

        if all_hours
            && all_months
            && all_days
            && let Some(step) = uniform_step(self.minutes, 0, 59)
            && step > 1
        {
            return format!("Every {step} minutes");
        }

        if all_months
            && all_days
            && self.minutes.count_ones() == 1
            && let Some(minute) = first_bit_u64(self.minutes)
        {
            if all_hours {
                if minute == 0 {
                    return "Every hour".to_string();
                }
                return format!("Every hour at :{minute:02}");
            }
            if let Some(step) = uniform_step(u64::from(self.hours), 0, 23)
                && step > 1
            {
                return format!("Every {step} hours at :{minute:02}");
            }
            if self.hours.count_ones() == 1
                && let Some(hour) = first_bit_u64(u64::from(self.hours))
            {
                return format!("Every day at {hour:02}:{minute:02}");
            }
        }

        if all_months
            && self.dom_is_wildcard
            && all_dom
            && !all_dow
            && self.hours.count_ones() == 1
            && self.minutes.count_ones() == 1
            && let (Some(hour), Some(minute)) = (
                first_bit_u64(u64::from(self.hours)),
                first_bit_u64(self.minutes),
            )
        {
            let days = format_dow_mask(self.days_of_week);
            return format!("{days} at {hour:02}:{minute:02}");
        }

        if all_months
            && !all_dom
            && self.dow_is_wildcard
            && all_dow
            && self.days_of_month.count_ones() == 1
            && self.hours.count_ones() == 1
            && self.minutes.count_ones() == 1
            && let (Some(dom), Some(hour), Some(minute)) = (
                first_bit_u64(u64::from(self.days_of_month)),
                first_bit_u64(u64::from(self.hours)),
                first_bit_u64(self.minutes),
            )
        {
            return format!("Monthly on day {dom} at {hour:02}:{minute:02}");
        }

        self.raw.clone()
    }
}

impl FromStr for CronExpr {
    type Err = CronError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CronExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[derive(Debug, Clone, Copy)]
enum FieldKind {
    Minute,
    Hour,
    DayOfMonth,
    Month,
    DayOfWeek,
}

impl FieldKind {
    fn label(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::DayOfMonth => "day-of-month",
            Self::Month => "month",
            Self::DayOfWeek => "day-of-week",
        }
    }
}

fn parse_field(
    full_expr: &str,
    field: &str,
    min: u8,
    max: u8,
    kind: FieldKind,
) -> Result<u64, CronError> {
    if field.is_empty() {
        return Err(invalid(
            full_expr,
            &format!("{} field cannot be empty", kind.label()),
        ));
    }

    if field.contains('?') || field.contains('#') || field.eq_ignore_ascii_case("L") {
        return Err(invalid(
            full_expr,
            &format!(
                "unsupported token `{field}` in {} field (extended cron modifiers ?, #, L, W are not supported)",
                kind.label()
            ),
        ));
    }

    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(invalid(
                full_expr,
                &format!("empty list item in {} field", kind.label()),
            ));
        }
        mask |= parse_part(full_expr, part, min, max, kind)?;
    }

    if mask == 0 {
        return Err(invalid(
            full_expr,
            &format!("{} field matched no values", kind.label()),
        ));
    }

    Ok(mask)
}

fn parse_part(
    full_expr: &str,
    part: &str,
    min: u8,
    max: u8,
    kind: FieldKind,
) -> Result<u64, CronError> {
    let mut slash_parts = part.split('/');
    let range_str = slash_parts.next().unwrap_or("");
    let step_str = slash_parts.next();
    if slash_parts.next().is_some() {
        return Err(invalid(
            full_expr,
            &format!("invalid step syntax `{part}` in {} field", kind.label()),
        ));
    }

    let step: u8 = match step_str {
        None => 1,
        Some(s) => {
            let parsed: u8 = s.parse().map_err(|_| {
                invalid(
                    full_expr,
                    &format!("invalid step `{s}` in {} field", kind.label()),
                )
            })?;
            if parsed == 0 {
                return Err(invalid(
                    full_expr,
                    &format!("step must be >= 1 in {} field", kind.label()),
                ));
            }
            parsed
        }
    };

    let (start, end) = if range_str == "*" {
        let effective_max = if matches!(kind, FieldKind::DayOfWeek) {
            6
        } else {
            max
        };
        (min, effective_max)
    } else if let Some((lhs, rhs)) = range_str.split_once('-') {
        if rhs.contains('-') {
            return Err(invalid(
                full_expr,
                &format!("invalid range `{range_str}` in {} field", kind.label()),
            ));
        }
        let s = parse_atom(full_expr, lhs, min, max, kind)?;
        let raw_e = parse_atom(full_expr, rhs, min, max, kind)?;
        // Allow `FRI-SUN` (5-0 -> 5-7) and `5-7` in day-of-week before folding 7 -> 0.
        let e = if matches!(kind, FieldKind::DayOfWeek) && s > 0 && raw_e == 0 {
            7
        } else {
            raw_e
        };
        if s > e {
            return Err(invalid(
                full_expr,
                &format!("range start {s} exceeds end {e} in {} field", kind.label()),
            ));
        }
        (s, e)
    } else {
        let v = parse_atom(full_expr, range_str, min, max, kind)?;
        if step_str.is_some() {
            let effective_max = if matches!(kind, FieldKind::DayOfWeek) {
                6
            } else {
                max
            };
            let start_v = if matches!(kind, FieldKind::DayOfWeek) && v == 7 {
                0
            } else {
                v
            };
            (start_v, effective_max)
        } else {
            (v, v)
        }
    };

    let mut mask = 0u64;
    let mut cur = start;
    while cur <= end {
        let bit = if matches!(kind, FieldKind::DayOfWeek) && cur == 7 {
            0
        } else {
            cur
        };
        mask |= 1u64 << bit;
        match cur.checked_add(step) {
            Some(next) => cur = next,
            None => break,
        }
    }

    Ok(mask)
}

fn parse_atom(
    full_expr: &str,
    token: &str,
    min: u8,
    max: u8,
    kind: FieldKind,
) -> Result<u8, CronError> {
    if token.is_empty() {
        return Err(invalid(
            full_expr,
            &format!("missing value in {} field", kind.label()),
        ));
    }
    if let Ok(num) = token.parse::<u8>() {
        if num < min || num > max {
            return Err(invalid(
                full_expr,
                &format!(
                    "value {num} out of range ({min}..={max}) in {} field",
                    kind.label()
                ),
            ));
        }
        return Ok(num);
    }

    match kind {
        FieldKind::Month => parse_month_name(token).ok_or_else(|| {
            invalid(
                full_expr,
                &format!("invalid month `{token}`; expected 1..=12 or JAN..=DEC"),
            )
        }),
        FieldKind::DayOfWeek => parse_dow_name(token).ok_or_else(|| {
            invalid(
                full_expr,
                &format!("invalid weekday `{token}`; expected 0..=7 or SUN..=SAT"),
            )
        }),
        _ => Err(invalid(
            full_expr,
            &format!("invalid value `{token}` in {} field", kind.label()),
        )),
    }
}

fn parse_month_name(token: &str) -> Option<u8> {
    match token.to_ascii_uppercase().as_str() {
        "JAN" | "JANUARY" => Some(1),
        "FEB" | "FEBRUARY" => Some(2),
        "MAR" | "MARCH" => Some(3),
        "APR" | "APRIL" => Some(4),
        "MAY" => Some(5),
        "JUN" | "JUNE" => Some(6),
        "JUL" | "JULY" => Some(7),
        "AUG" | "AUGUST" => Some(8),
        "SEP" | "SEPT" | "SEPTEMBER" => Some(9),
        "OCT" | "OCTOBER" => Some(10),
        "NOV" | "NOVEMBER" => Some(11),
        "DEC" | "DECEMBER" => Some(12),
        _ => None,
    }
}

fn parse_dow_name(token: &str) -> Option<u8> {
    match token.to_ascii_uppercase().as_str() {
        "SUN" | "SUNDAY" => Some(0),
        "MON" | "MONDAY" => Some(1),
        "TUE" | "TUES" | "TUESDAY" => Some(2),
        "WED" | "WEDNESDAY" => Some(3),
        "THU" | "THUR" | "THURS" | "THURSDAY" => Some(4),
        "FRI" | "FRIDAY" => Some(5),
        "SAT" | "SATURDAY" => Some(6),
        _ => None,
    }
}

fn has_any_valid_dom_in_months(days_of_month: u32, months: u16) -> bool {
    const MAX_DAYS: [u8; 13] = [0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for month in 1..=12u8 {
        if (months & (1u16 << month)) == 0 {
            continue;
        }
        for day in 1..=MAX_DAYS[month as usize] {
            if (days_of_month & (1u32 << day)) != 0 {
                return true;
            }
        }
    }
    false
}

fn first_bit_u64(mask: u64) -> Option<u8> {
    if mask == 0 {
        None
    } else {
        Some(mask.trailing_zeros() as u8)
    }
}

fn uniform_step(mask: u64, min: u8, max: u8) -> Option<u8> {
    let mut prev: Option<u8> = None;
    let mut step: Option<u8> = None;
    let mut count = 0usize;
    for v in min..=max {
        if (mask & (1u64 << v)) != 0 {
            if let Some(p) = prev {
                let diff = v - p;
                match step {
                    None => step = Some(diff),
                    Some(s) if s != diff => return None,
                    _ => {}
                }
            } else if v != min {
                return None;
            }
            prev = Some(v);
            count += 1;
        }
    }
    let s = step?;
    let expected_count = ((max - min) / s) as usize + 1;
    (count == expected_count).then_some(s)
}

fn format_dow_mask(mask: u8) -> String {
    if mask == 0b011_1110 {
        return "Weekdays".to_string();
    }
    if mask == 0b100_0001 {
        return "Weekends".to_string();
    }
    const NAMES: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    let matched: Vec<&str> = (0..7)
        .filter(|bit| (mask & (1u8 << bit)) != 0)
        .map(|bit| NAMES[bit as usize])
        .collect();
    if matched.len() == 1 {
        format!("Every {}", matched[0])
    } else {
        format!("Every {}", matched.join(", "))
    }
}

fn invalid(expr: &str, reason: &str) -> CronError {
    CronError::ScheduleInvalid {
        expr: expr.to_string(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_aliases_to_expected_masks() {
        let daily = CronExpr::parse("@daily").unwrap();
        assert!(daily.matches_parts(6, 15, 1, 0, 0));
        assert!(!daily.matches_parts(6, 15, 1, 0, 1));

        let weekly = CronExpr::parse("@weekly").unwrap();
        assert!(weekly.matches_parts(6, 14, 0, 0, 0));
        assert!(!weekly.matches_parts(6, 15, 1, 0, 0));

        let yearly = CronExpr::parse("@annually").unwrap();
        assert!(yearly.matches_parts(1, 1, 4, 0, 0));
        assert!(!yearly.matches_parts(2, 1, 0, 0, 0));
    }

    #[test]
    fn weekday_seven_and_zero_both_match_sunday() {
        let expr = CronExpr::parse("30 2 * * 7").unwrap();
        assert!(expr.matches_parts(3, 1, 0, 2, 30));
        assert!(!expr.matches_parts(3, 2, 1, 2, 30));

        let named = CronExpr::parse("0 9 * * MON-FRI").unwrap();
        assert!(named.matches_parts(3, 2, 1, 9, 0));
        assert!(named.matches_parts(3, 6, 5, 9, 0));
        assert!(!named.matches_parts(3, 7, 6, 9, 0));
        assert!(!named.matches_parts(3, 8, 0, 9, 0));
    }

    #[test]
    fn dom_and_dow_use_vixie_or_semantics_when_both_restricted() {
        let expr = CronExpr::parse("0 12 15 * MON").unwrap();
        assert!(expr.matches_parts(6, 15, 3, 12, 0));
        assert!(expr.matches_parts(6, 1, 1, 12, 0));
        assert!(!expr.matches_parts(6, 2, 2, 12, 0));
    }

    #[test]
    fn rejects_invalid_field_counts_steps_and_extended_modifiers() {
        assert!(CronExpr::parse("").is_err());
        assert!(CronExpr::parse("0 * * * * *").is_err());
        assert!(CronExpr::parse("*/0 * * * *").is_err());
        assert!(CronExpr::parse("60 * * * *").is_err());
        assert!(CronExpr::parse("0 24 * * *").is_err());
        assert!(CronExpr::parse("0 0 0 * *").is_err());
        assert!(CronExpr::parse("0 0 * 13 *").is_err());
        assert!(CronExpr::parse("0 0 ? * MON").is_err());
        assert!(CronExpr::parse("0 0 * * MON#1").is_err());
        assert!(CronExpr::parse("@reboot").is_err());
    }

    #[test]
    fn human_descriptions_cover_common_schedules() {
        assert_eq!(
            CronExpr::parse("* * * * *").unwrap().describe(),
            "Every minute"
        );
        assert_eq!(
            CronExpr::parse("*/15 * * * *").unwrap().describe(),
            "Every 15 minutes"
        );
        assert_eq!(CronExpr::parse("@hourly").unwrap().describe(), "Every hour");
        assert_eq!(
            CronExpr::parse("30 2 * * MON").unwrap().describe(),
            "Every Monday at 02:30"
        );
        assert_eq!(
            CronExpr::parse("0 9 * * MON-FRI").unwrap().describe(),
            "Weekdays at 09:00"
        );
    }

    #[test]
    fn stepped_wildcard_in_dom_uses_vixie_and_with_dow() {
        let expr = CronExpr::parse("0 9 */2 * MON").unwrap();
        // Odd day that is Monday matches.
        assert!(expr.matches_day(1, 1));
        // Odd day that is Tuesday must NOT match (Vixie treats `*/2` as star -> AND).
        assert!(!expr.matches_day(3, 2));
        // Even day that is Monday must NOT match.
        assert!(!expr.matches_day(2, 1));
    }

    #[test]
    fn named_day_of_week_range_ending_on_sunday_is_accepted() {
        let expr = CronExpr::parse("0 9 * * FRI-SUN").unwrap();
        assert!(expr.matches_day(1, 5));
        assert!(expr.matches_day(1, 6));
        assert!(expr.matches_day(1, 0));
        assert!(!expr.matches_day(1, 1));
    }

    #[test]
    fn impossible_calendar_dates_are_rejected() {
        assert!(CronExpr::parse("0 0 30 2 *").is_err());
        assert!(CronExpr::parse("0 0 31 4 *").is_err());
        assert!(CronExpr::parse("0 0 31 6,9,11 *").is_err());
        // Feb 29 is valid (leap years), and Apr 31 with an explicit weekday still fires on that weekday.
        assert!(CronExpr::parse("0 0 29 2 *").is_ok());
        assert!(CronExpr::parse("0 0 31 4 MON").is_ok());
    }

    #[test]
    fn stepped_day_fields_are_not_described_as_every_day() {
        assert_eq!(
            CronExpr::parse("0 9 */10 * *").unwrap().describe(),
            "0 9 */10 * *"
        );
        assert_eq!(
            CronExpr::parse("0 0 */2 * *").unwrap().describe(),
            "0 0 */2 * *"
        );
        assert_eq!(
            CronExpr::parse("*/10 * */5 * *").unwrap().describe(),
            "*/10 * */5 * *"
        );
        assert_eq!(
            CronExpr::parse("0 0 */2 * MON").unwrap().describe(),
            "0 0 */2 * MON"
        );
        assert_eq!(
            CronExpr::parse("0 9 1 * */2").unwrap().describe(),
            "0 9 1 * */2"
        );
        // Restricted full ranges combined with another day field follow Vixie
        // OR semantics (fire every day) and must not be described as restricted.
        assert_eq!(
            CronExpr::parse("0 9 1-31 * MON").unwrap().describe(),
            "0 9 1-31 * MON"
        );
        assert_eq!(
            CronExpr::parse("0 9 15 * 0-6").unwrap().describe(),
            "0 9 15 * 0-6"
        );
        // Plain monthly and daily schedules still produce human descriptions.
        assert_eq!(
            CronExpr::parse("0 9 1 * *").unwrap().describe(),
            "Monthly on day 1 at 09:00"
        );
        assert_eq!(
            CronExpr::parse("0 9 * * *").unwrap().describe(),
            "Every day at 09:00"
        );
    }
}
