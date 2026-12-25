use crate::error::PolicyError;
use crate::schema::{KidProfile, PolicyDefaults};
use std::collections::BTreeMap;
use std::fmt;
use time::{Date, Month};

/// Day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Ok(Self::Mon),
            "tue" | "tues" | "tuesday" => Ok(Self::Tue),
            "wed" | "wednesday" => Ok(Self::Wed),
            "thu" | "thur" | "thurs" | "thursday" => Ok(Self::Thu),
            "fri" | "friday" => Ok(Self::Fri),
            "sat" | "saturday" => Ok(Self::Sat),
            "sun" | "sunday" => Ok(Self::Sun),
            _ => Err(PolicyError::InvalidWeekday {
                value: raw.to_string(),
            }),
        }
    }

    pub fn is_weekend(self) -> bool {
        matches!(self, Self::Sat | Self::Sun)
    }

    fn from_time_weekday(w: time::Weekday) -> Self {
        match w {
            time::Weekday::Monday => Self::Mon,
            time::Weekday::Tuesday => Self::Tue,
            time::Weekday::Wednesday => Self::Wed,
            time::Weekday::Thursday => Self::Thu,
            time::Weekday::Friday => Self::Fri,
            time::Weekday::Saturday => Self::Sat,
            time::Weekday::Sunday => Self::Sun,
        }
    }
}

/// Validated civil calendar date (`YYYY-MM-DD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDate {
    inner: Date,
}

impl LocalDate {
    pub fn new(year: i32, month: u8, day: u8) -> Result<Self, PolicyError> {
        let m = Month::try_from(month).map_err(|_| PolicyError::InvalidDate {
            value: format!("{:04}-{:02}-{:02}", year, month, day),
            reason: "month out of range 1..=12".to_string(),
        })?;
        let inner = Date::from_calendar_date(year, m, day).map_err(|e| PolicyError::InvalidDate {
            value: format!("{:04}-{:02}-{:02}", year, month, day),
            reason: e.to_string(),
        })?;
        Ok(Self { inner })
    }

    /// Parse strict `YYYY-MM-DD`.
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
            return Err(PolicyError::InvalidDate {
                value: raw.to_string(),
                reason: "expected YYYY-MM-DD".to_string(),
            });
        }
        let year: i32 = parts[0].parse().map_err(|_| PolicyError::InvalidDate {
            value: raw.to_string(),
            reason: "invalid year".to_string(),
        })?;
        let month: u8 = parts[1].parse().map_err(|_| PolicyError::InvalidDate {
            value: raw.to_string(),
            reason: "invalid month".to_string(),
        })?;
        let day: u8 = parts[2].parse().map_err(|_| PolicyError::InvalidDate {
            value: raw.to_string(),
            reason: "invalid day".to_string(),
        })?;
        Self::new(year, month, day)
    }

    pub fn year(self) -> i32 {
        self.inner.year()
    }

    pub fn month(self) -> u8 {
        self.inner.month() as u8
    }

    pub fn day(self) -> u8 {
        self.inner.day()
    }

    pub fn weekday(self) -> Weekday {
        Weekday::from_time_weekday(self.inner.weekday())
    }

    pub fn days_in_month(self) -> u8 {
        self.inner.month().length(self.inner.year())
    }
}

impl fmt::Display for LocalDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year(), self.month(), self.day())
    }
}

/// Validated 24-hour local wall-clock time (`HH:MM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalTime {
    hour: u8,
    minute: u8,
}

impl LocalTime {
    pub fn new(hour: u8, minute: u8) -> Result<Self, PolicyError> {
        if hour > 23 || minute > 59 {
            return Err(PolicyError::InvalidTime {
                value: format!("{:02}:{:02}", hour, minute),
                reason: "hour must be 00..=23 and minute 00..=59".to_string(),
            });
        }
        Ok(Self { hour, minute })
    }

    /// Parse strict `HH:MM`.
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        let (h_str, m_str) = trimmed.split_once(':').ok_or_else(|| PolicyError::InvalidTime {
            value: raw.to_string(),
            reason: "expected HH:MM".to_string(),
        })?;
        if h_str.len() != 2 || m_str.len() != 2 {
            return Err(PolicyError::InvalidTime {
                value: raw.to_string(),
                reason: "expected two-digit HH:MM".to_string(),
            });
        }
        let hour: u8 = h_str.parse().map_err(|_| PolicyError::InvalidTime {
            value: raw.to_string(),
            reason: "invalid hour".to_string(),
        })?;
        let minute: u8 = m_str.parse().map_err(|_| PolicyError::InvalidTime {
            value: raw.to_string(),
            reason: "invalid minute".to_string(),
        })?;
        Self::new(hour, minute)
    }

    pub fn hour(self) -> u8 {
        self.hour
    }

    pub fn minute(self) -> u8 {
        self.minute
    }

    pub fn minutes_since_midnight(self) -> u16 {
        u16::from(self.hour) * 60 + u16::from(self.minute)
    }

    /// Returns `true` if `self` lies inside `[start, end)`, supporting midnight-crossing windows
    /// (e.g., `22:00..06:00`).
    pub fn is_in_window(self, start: LocalTime, end: LocalTime) -> bool {
        let t = self.minutes_since_midnight();
        let s = start.minutes_since_midnight();
        let e = end.minutes_since_midnight();
        if s < e {
            t >= s && t < e
        } else if s > e {
            t >= s || t < e
        } else {
            false
        }
    }

    /// Minutes from `self` forward until `target` (wrapping around midnight, 0..=1439).
    pub fn minutes_until(self, target: LocalTime) -> u16 {
        let cur = self.minutes_since_midnight();
        let dst = target.minutes_since_midnight();
        if dst >= cur {
            dst - cur
        } else {
            (1440 - cur) + dst
        }
    }
}

impl fmt::Display for LocalTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// Combined local civil date and time used for deterministic policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocalDateTime {
    pub date: LocalDate,
    pub time: LocalTime,
}

impl LocalDateTime {
    pub fn new(date: LocalDate, time: LocalTime) -> Self {
        Self { date, time }
    }
}

/// Ordinal selector for recurring monthly/weekly rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecurrenceOrdinal {
    First,
    Second,
    Third,
    Fourth,
    Last,
    Every,
}

/// Parsed recurrence rule such as `"first_friday"` or `"last_saturday"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecurrenceRule {
    pub ordinal: RecurrenceOrdinal,
    pub weekday: Weekday,
}

impl RecurrenceRule {
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim().to_ascii_lowercase();
        let (ord_str, day_str) =
            trimmed
                .split_once('_')
                .ok_or_else(|| PolicyError::InvalidRecurrenceRule {
                    value: raw.to_string(),
                    reason: "expected '<ordinal>_<weekday>' such as 'first_friday'".to_string(),
                })?;
        let ordinal = match ord_str {
            "first" | "1st" => RecurrenceOrdinal::First,
            "second" | "2nd" => RecurrenceOrdinal::Second,
            "third" | "3rd" => RecurrenceOrdinal::Third,
            "fourth" | "4th" => RecurrenceOrdinal::Fourth,
            "last" => RecurrenceOrdinal::Last,
            "every" => RecurrenceOrdinal::Every,
            _ => {
                return Err(PolicyError::InvalidRecurrenceRule {
                    value: raw.to_string(),
                    reason: format!("unknown ordinal '{}'", ord_str),
                });
            }
        };
        let weekday = Weekday::parse(day_str).map_err(|_| PolicyError::InvalidRecurrenceRule {
            value: raw.to_string(),
            reason: format!("unknown weekday '{}'", day_str),
        })?;
        Ok(Self { ordinal, weekday })
    }

    pub fn matches(self, date: LocalDate) -> bool {
        if date.weekday() != self.weekday {
            return false;
        }
        let d = date.day();
        match self.ordinal {
            RecurrenceOrdinal::First => (1..=7).contains(&d),
            RecurrenceOrdinal::Second => (8..=14).contains(&d),
            RecurrenceOrdinal::Third => (15..=21).contains(&d),
            RecurrenceOrdinal::Fourth => (22..=28).contains(&d),
            RecurrenceOrdinal::Last => d + 7 > date.days_in_month(),
            RecurrenceOrdinal::Every => true,
        }
    }
}

/// Returns `true` if `date` falls under the profile's manual holiday toggle or any configured `holiday_date_ranges`.
pub fn is_holiday(profile: &KidProfile, date: LocalDate) -> bool {
    if profile.holiday_override_active {
        return true;
    }
    for range in &profile.holiday_date_ranges {
        if let (Ok(start), Ok(end)) = (
            LocalDate::parse(&range.start_date),
            LocalDate::parse(&range.end_date),
        ) {
            if date >= start && date <= end {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `date` should use weekend budgets & curfew windows (Saturday, Sunday, or holiday).
pub fn is_weekend_or_holiday(profile: &KidProfile, date: LocalDate) -> bool {
    date.weekday().is_weekend() || is_holiday(profile, date)
}

/// Which rule supplied the effective curfew window on a given day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurfewSource {
    Weekday,
    WeekendOrHoliday,
    RecurrenceOverride { label: String, rule: String },
}

/// Active hardware enforcement actions triggered while in curfew.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwareCurfewActions {
    pub disable_mic: bool,
    pub disable_webcam: bool,
    pub alert_mic_after_curfew: bool,
    pub mute_audio: bool,
}

/// Detailed result of evaluating a profile's curfew schedule at a specific local date & time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurfewEvaluation {
    pub allowed: bool,
    pub source: CurfewSource,
    pub allow_start: LocalTime,
    pub allow_end: LocalTime,
    pub minutes_until_curfew: Option<u16>,
    pub minutes_until_unlock: Option<u16>,
    pub bonus_minutes: u32,
    pub hardware_actions: HardwareCurfewActions,
}

fn find_matching_recurrence_override(
    profile: &KidProfile,
    date: LocalDate,
) -> Option<&crate::schema::RecurrenceOverride> {
    for ov in &profile.curfews.recurrence_overrides {
        if let Ok(rule) = RecurrenceRule::parse(&ov.rule) {
            if rule.matches(date) {
                return Some(ov);
            }
        }
    }
    None
}

/// Evaluate whether a profile is currently within allowed operating hours or in curfew.
pub fn evaluate_curfew(profile: &KidProfile, dt: LocalDateTime) -> CurfewEvaluation {
    let (source, start_str, end_str, bonus_minutes) =
        if let Some(ov) = find_matching_recurrence_override(profile, dt.date) {
            (
                CurfewSource::RecurrenceOverride {
                    label: ov.label.clone(),
                    rule: ov.rule.clone(),
                },
                ov.allow_start.as_str(),
                ov.allow_end.as_str(),
                ov.bonus_minutes,
            )
        } else if is_weekend_or_holiday(profile, dt.date) {
            (
                CurfewSource::WeekendOrHoliday,
                profile.curfews.weekend.allow_start.as_str(),
                profile.curfews.weekend.allow_end.as_str(),
                0,
            )
        } else {
            (
                CurfewSource::Weekday,
                profile.curfews.weekday.allow_start.as_str(),
                profile.curfews.weekday.allow_end.as_str(),
                0,
            )
        };

    // Validated documents always parse cleanly; fallback fails closed (00:00..00:00 -> disallowed).
    let allow_start = LocalTime::parse(start_str).unwrap_or(LocalTime { hour: 0, minute: 0 });
    let allow_end = LocalTime::parse(end_str).unwrap_or(LocalTime { hour: 0, minute: 0 });
    let allowed = dt.time.is_in_window(allow_start, allow_end);

    if allowed {
        CurfewEvaluation {
            allowed: true,
            source,
            allow_start,
            allow_end,
            minutes_until_curfew: Some(dt.time.minutes_until(allow_end)),
            minutes_until_unlock: None,
            bonus_minutes,
            hardware_actions: HardwareCurfewActions::default(),
        }
    } else {
        CurfewEvaluation {
            allowed: false,
            source,
            allow_start,
            allow_end,
            minutes_until_curfew: None,
            minutes_until_unlock: Some(dt.time.minutes_until(allow_start)),
            bonus_minutes,
            hardware_actions: HardwareCurfewActions {
                disable_mic: profile.hardware_controls.mic_curfew_disable,
                disable_webcam: profile.hardware_controls.webcam_curfew_disable,
                alert_mic_after_curfew: profile.hardware_controls.mic_alert_after_curfew,
                mute_audio: profile.hardware_controls.night_audio_mute,
            },
        }
    }
}

/// Returns `true` if Homework Mode is currently active (either manually toggled or inside a scheduled window).
pub fn is_homework_mode_active(profile: &KidProfile, dt: LocalDateTime) -> bool {
    if profile.homework_mode.enabled_manual {
        return true;
    }
    let today = dt.date.weekday();
    for sched in &profile.homework_mode.schedules {
        let day_matches = sched
            .days
            .iter()
            .filter_map(|d| Weekday::parse(d).ok())
            .any(|w| w == today);
        if !day_matches {
            continue;
        }
        if let (Ok(start), Ok(end)) = (LocalTime::parse(&sched.start), LocalTime::parse(&sched.end))
        {
            if dt.time.is_in_window(start, end) {
                return true;
            }
        }
    }
    false
}

/// Mutable per-day screen-time ledger for one kid profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BudgetState {
    pub used_minutes: u32,
    pub banked_minutes: u32,
    pub chore_bonus_minutes: u32,
    pub parent_bonus_minutes: u32,
    pub emitted_warnings: Vec<u32>,
    pub completed_chores: BTreeMap<String, u32>,
}

/// Computed screen-time budget snapshot and newly crossed warning thresholds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetEvaluation {
    pub base_minutes: u32,
    pub recurrence_bonus_minutes: u32,
    pub banked_minutes: u32,
    pub chore_bonus_minutes: u32,
    pub parent_bonus_minutes: u32,
    pub total_allowance_minutes: u32,
    pub used_minutes: u32,
    pub remaining_minutes: u32,
    pub exhausted: bool,
    pub newly_triggered_warnings: Vec<u32>,
}

/// Evaluate remaining daily budget and compute any newly crossed warning thresholds (e.g., 15, 5, 1 min).
pub fn evaluate_budget(
    defaults: &PolicyDefaults,
    profile: &KidProfile,
    date: LocalDate,
    state: &BudgetState,
) -> BudgetEvaluation {
    let base_minutes = if is_weekend_or_holiday(profile, date) {
        profile.budgets.weekend_minutes
    } else {
        profile.budgets.weekday_minutes
    };

    let recurrence_bonus_minutes = find_matching_recurrence_override(profile, date)
        .map(|ov| ov.bonus_minutes)
        .unwrap_or(0);

    let banked_minutes = if profile.budgets.time_bank.enabled {
        state
            .banked_minutes
            .min(profile.budgets.time_bank.max_bank_minutes)
    } else {
        0
    };

    let total_allowance_minutes = base_minutes
        .saturating_add(recurrence_bonus_minutes)
        .saturating_add(banked_minutes)
        .saturating_add(state.chore_bonus_minutes)
        .saturating_add(state.parent_bonus_minutes);

    let remaining_minutes = total_allowance_minutes.saturating_sub(state.used_minutes);
    let exhausted = remaining_minutes == 0;

    let mut newly_triggered_warnings: Vec<u32> = defaults
        .warning_thresholds_mins
        .iter()
        .copied()
        .filter(|t| remaining_minutes <= *t && !state.emitted_warnings.contains(t))
        .collect();
    newly_triggered_warnings.sort_unstable_by(|a, b| b.cmp(a));
    newly_triggered_warnings.dedup();

    BudgetEvaluation {
        base_minutes,
        recurrence_bonus_minutes,
        banked_minutes,
        chore_bonus_minutes: state.chore_bonus_minutes,
        parent_bonus_minutes: state.parent_bonus_minutes,
        total_allowance_minutes,
        used_minutes: state.used_minutes,
        remaining_minutes,
        exhausted,
        newly_triggered_warnings,
    }
}

/// Compute the end-of-day banked minutes to carry over to the next day.
///
/// Unused base daily minutes roll over at `rollover_percent%`, added to any unspent banked minutes
/// from today, and capped at `max_bank_minutes`.
pub fn compute_end_of_day_rollover(
    profile: &KidProfile,
    date: LocalDate,
    state: &BudgetState,
) -> u32 {
    let tb = &profile.budgets.time_bank;
    if !tb.enabled || tb.max_bank_minutes == 0 {
        return 0;
    }

    let base_minutes = if is_weekend_or_holiday(profile, date) {
        profile.budgets.weekend_minutes
    } else {
        profile.budgets.weekday_minutes
    };
    let recurrence_bonus = find_matching_recurrence_override(profile, date)
        .map(|ov| ov.bonus_minutes)
        .unwrap_or(0);

    let non_bank_pool = base_minutes
        .saturating_add(recurrence_bonus)
        .saturating_add(state.chore_bonus_minutes)
        .saturating_add(state.parent_bonus_minutes);

    let unused_base = base_minutes.saturating_sub(state.used_minutes);
    let bank_spent = state.used_minutes.saturating_sub(non_bank_pool);
    let remaining_bank = state
        .banked_minutes
        .min(tb.max_bank_minutes)
        .saturating_sub(bank_spent);

    let rolled_today = (unused_base.saturating_mul(u32::from(tb.rollover_percent))) / 100;
    remaining_bank
        .saturating_add(rolled_today)
        .min(tb.max_bank_minutes)
}

/// Award a chore's bonus minutes to `state`, enforcing `max_per_day`.
pub fn apply_chore_reward(
    profile: &KidProfile,
    state: &mut BudgetState,
    chore_id: &str,
) -> Result<u32, PolicyError> {
    let chore = profile
        .chores
        .iter()
        .find(|c| c.id == chore_id)
        .ok_or_else(|| PolicyError::Validation {
            field: "chore_id".to_string(),
            reason: format!(
                "unknown chore '{}' for profile '{}'",
                chore_id, profile.profile_id
            ),
        })?;

    let completed = state.completed_chores.entry(chore.id.clone()).or_insert(0);
    if *completed >= chore.max_per_day {
        return Err(PolicyError::Validation {
            field: "chore_id".to_string(),
            reason: format!(
                "chore '{}' already reached max_per_day ({})",
                chore.id, chore.max_per_day
            ),
        });
    }

    *completed += 1;
    state.chore_bonus_minutes = state
        .chore_bonus_minutes
        .saturating_add(chore.reward_minutes);
    Ok(chore.reward_minutes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dates_times_and_leap_years() {
        let leap = LocalDate::parse("2028-02-29").unwrap();
        assert_eq!(leap.days_in_month(), 29);
        assert!(LocalDate::parse("2026-02-29").is_err());

        let t = LocalTime::parse("23:30").unwrap();
        let start = LocalTime::parse("22:00").unwrap();
        let end = LocalTime::parse("06:00").unwrap();
        assert!(t.is_in_window(start, end));
        assert!(LocalTime::parse("05:59").unwrap().is_in_window(start, end));
        assert!(!LocalTime::parse("06:00").unwrap().is_in_window(start, end));
        assert_eq!(t.minutes_until(end), 390);
    }

    #[test]
    fn recurrence_rules_match_expected_calendar_dates() {
        let first_fri = RecurrenceRule::parse("first_friday").unwrap();
        // December 2026: Dec 4 is the first Friday, Dec 11 is the second Friday.
        assert!(first_fri.matches(LocalDate::new(2026, 12, 4).unwrap()));
        assert!(!first_fri.matches(LocalDate::new(2026, 12, 11).unwrap()));

        let last_thu = RecurrenceRule::parse("last_thursday").unwrap();
        // December 2026: Dec 31 is Thursday (last Thursday), Dec 24 is not.
        assert!(last_thu.matches(LocalDate::new(2026, 12, 31).unwrap()));
        assert!(!last_thu.matches(LocalDate::new(2026, 12, 24).unwrap()));
    }
}
