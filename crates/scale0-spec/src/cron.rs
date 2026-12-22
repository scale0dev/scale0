// SPDX-License-Identifier: Apache-2.0
//! Five-field cron schedules: parsing and matching. Pure; the caller supplies the time.
//!
//! Fields are minute, hour, day of month, month, day of week. Each takes `*`, a number, a range
//! `a-b`, a list `a,b`, and a step `*/n` or `a-b/n`. Months and weekdays also take three-letter
//! names. Sunday is 0 or 7. When both day fields are restricted, a day matches if either does
//! (the classic rule).

/// A parsed schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    days_any: bool,
    weekdays_any: bool,
}

/// Why a schedule was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CronError(pub String);

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn value(s: &str, names: &[&str], base: u32) -> Option<u32> {
    if let Ok(n) = s.parse::<u32>() {
        return Some(n);
    }
    let lower = s.to_ascii_lowercase();
    names
        .iter()
        .position(|n| *n == lower)
        .and_then(|i| u32::try_from(i).ok())
        .map(|i| i + base)
}

/// The set bits of one field, as a mask over `min..=max`.
fn field(text: &str, min: u32, max: u32, names: &[&str], name_base: u32) -> Result<u64, CronError> {
    let bad = |why: &str| CronError(format!("`{text}`: {why}"));
    let mut mask = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (
                r,
                s.parse::<u32>()
                    .map_err(|_| bad("the step is not a number"))?,
            ),
            None => (part, 1),
        };
        if step == 0 {
            return Err(bad("the step is zero"));
        }
        let (lo, hi) = if range == "*" || range == "?" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                value(a, names, name_base).ok_or_else(|| bad("not a number or name"))?,
                value(b, names, name_base).ok_or_else(|| bad("not a number or name"))?,
            )
        } else {
            let v = value(range, names, name_base).ok_or_else(|| bad("not a number or name"))?;
            // `5/10` means from 5 to the end, like `5-max/10`.
            if part.contains('/') { (v, max) } else { (v, v) }
        };
        if lo < min || hi > max || lo > hi {
            return Err(bad(&format!("outside {min}-{max}")));
        }
        let mut v = lo;
        while v <= hi {
            mask |= 1 << v;
            v += step;
        }
    }
    Ok(mask)
}

impl Schedule {
    /// # Errors
    /// The text is not five valid fields.
    pub fn parse(text: &str) -> Result<Self, CronError> {
        let f: Vec<&str> = text.split_whitespace().collect();
        let [min, hour, day, month, wday] = f[..] else {
            return Err(CronError("expected five fields".into()));
        };
        let mut weekdays = field(wday, 0, 7, &DAYS, 0)?;
        if weekdays & (1 << 7) != 0 {
            weekdays = (weekdays | 1) & !(1 << 7);
        }
        // Bounded by the field ranges above.
        #[allow(clippy::cast_possible_truncation)]
        Ok(Self {
            minutes: field(min, 0, 59, &[], 0)?,
            hours: field(hour, 0, 23, &[], 0)? as u32,
            days: field(day, 1, 31, &[], 0)? as u32,
            months: field(month, 1, 12, &MONTHS, 1)? as u16,
            weekdays: weekdays as u8,
            days_any: day == "*" || day == "?",
            weekdays_any: wday == "*" || wday == "?",
        })
    }

    /// Whether the minute `unix_secs` falls in (UTC) is one the schedule names.
    #[must_use]
    pub fn matches(&self, unix_secs: u64) -> bool {
        let minute = (unix_secs / 60) % 60;
        let hour = (unix_secs / 3600) % 24;
        let (_, month, day) = civil(unix_secs / 86_400);
        // 1970-01-01 was a Thursday (4).
        let weekday = (unix_secs / 86_400 + 4) % 7;
        let day_ok = self.days & (1 << day) != 0;
        let weekday_ok = self.weekdays & (1 << weekday) != 0;
        let days = match (self.days_any, self.weekdays_any) {
            (false, false) => day_ok || weekday_ok,
            (false, true) => day_ok,
            (true, false) => weekday_ok,
            (true, true) => true,
        };
        self.minutes & (1 << minute) != 0
            && self.hours & (1 << hour) != 0
            && self.months & (1 << month) != 0
            && days
    }
}

/// Year, month (1-12) and day (1-31) of a day count since 1970-01-01 (civil-from-days).
fn civil(days: u64) -> (u64, u32, u32) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    // Both are small by construction.
    #[allow(clippy::cast_possible_truncation)]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    #[allow(clippy::cast_possible_truncation)]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-22 (a Tuesday) 03:30:00 UTC.
    const T: u64 = 1_797_910_200;

    #[test]
    fn flt037_schedules_match_the_minutes_they_name() {
        assert_eq!(civil(T / 86_400), (2026, 12, 22));
        assert!(Schedule::parse("30 3 * * *").unwrap().matches(T));
        assert!(!Schedule::parse("31 3 * * *").unwrap().matches(T));
        assert!(Schedule::parse("*/15 * * * *").unwrap().matches(T));
        assert!(Schedule::parse("30 3 22 12 *").unwrap().matches(T));
        assert!(Schedule::parse("30 3 * * tue").unwrap().matches(T));
        assert!(!Schedule::parse("30 3 * * mon").unwrap().matches(T));
        assert!(
            Schedule::parse("0-45/15 2-4 * dec 1-5")
                .unwrap()
                .matches(T - 30 * 60)
        );
        // Both day fields restricted: either may match.
        assert!(Schedule::parse("30 3 1 * tue").unwrap().matches(T));
        assert!(Schedule::parse("30 3 22 * mon").unwrap().matches(T));
        assert!(!Schedule::parse("30 3 1 * mon").unwrap().matches(T));
        // Sunday is 0 and 7.
        let sunday = T + 5 * 86_400;
        assert!(Schedule::parse("30 3 * * 0").unwrap().matches(sunday));
        assert!(Schedule::parse("30 3 * * 7").unwrap().matches(sunday));
    }

    #[test]
    fn flt037_bad_schedules_are_refused() {
        for bad in [
            "daily",
            "0 2 * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "*/0 * * * *",
            "5-2 * * * *",
            "* * * foo *",
        ] {
            assert!(Schedule::parse(bad).is_err(), "{bad}");
        }
    }
}
