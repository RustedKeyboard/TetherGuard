use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use crate::storage::ServerStore;
use crate::tunnel_server::format_utc_date;
use guard_policy::{PolicyDocument, Severity};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;

/// Default weekly rollup interval (7 days in seconds).
pub const WEEKLY_DIGEST_INTERVAL_SECS: u64 = 7 * 86_400;

/// One day's pooled screen-time & time-bank summary for a child profile.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct DailyTrendPoint {
    pub local_date: String,
    pub used_minutes: u32,
    pub banked_minutes: u32,
    pub bonus_minutes: u32,
}

/// Top budgeted application usage entry in a weekly digest.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TopAppEntry {
    pub app_name: String,
    pub minutes: u32,
}

/// Most-blocked domain entry in a weekly digest.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TopBlockedDomainEntry {
    pub domain: String,
    pub count: u64,
}

/// Alert counts grouped by severity for a child profile over the digest window.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
}

/// Weekly summary rollup for a single kid profile (numeric & domain-count metrics only; zero transcripts).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct KidWeeklyDigest {
    pub profile_id: String,
    pub display_name: String,
    pub trust_mode: bool,
    pub total_screen_minutes: u32,
    pub daily_average_minutes: u32,
    pub active_days: u32,
    pub start_bank_minutes: u32,
    pub end_bank_minutes: u32,
    pub time_bank_delta: i32,
    pub total_bonus_minutes: u32,
    pub daily_trend: Vec<DailyTrendPoint>,
    pub top_apps: Vec<TopAppEntry>,
    pub top_blocked_domains: Vec<TopBlockedDomainEntry>,
    pub blocked_installs: u64,
    pub tamper_events: u64,
    pub alerts_by_severity: SeverityCounts,
}

/// Complete household Weekly Family Digest rollup report.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WeeklyDigestReport {
    pub generated_at_epoch: u64,
    pub window_days: u32,
    pub start_date: String,
    pub end_date: String,
    pub kids: Vec<KidWeeklyDigest>,
    pub household_total_screen_minutes: u32,
    pub household_top_blocked_domains: Vec<TopBlockedDomainEntry>,
    pub summary_text: String,
}

/// Compute a self-contained rolling Weekly Family Digest directly from encrypted SQLite storage.
pub fn generate_weekly_digest(
    store: &ServerStore,
    policy: &PolicyDocument,
    now_epoch: u64,
    days: u32,
) -> Result<WeeklyDigestReport, ServerError> {
    let window_days = days.clamp(1, 30);
    let since_epoch = now_epoch.saturating_sub(u64::from(window_days.saturating_sub(1)) * 86_400);
    let start_date = format_utc_date(since_epoch);
    let end_date = format_utc_date(now_epoch);

    let events_since = now_epoch.saturating_sub(u64::from(window_days) * 86_400);
    let events = store.list_alert_events_since(events_since, 5000)?;

    let mut household_domains: BTreeMap<String, u64> = BTreeMap::new();
    let mut kids = Vec::new();
    let mut household_total_screen_minutes = 0u32;

    for prof in &policy.profiles {
        let pools = store.list_profile_daily_pools_in_range(
            &prof.profile_id,
            &start_date,
            &end_date,
        )?;

        let mut total_secs = 0u64;
        let mut total_bonus = 0u32;
        let mut app_secs: BTreeMap<String, u64> = BTreeMap::new();
        let mut daily_trend = Vec::new();

        for pool in &pools {
            total_secs = total_secs.saturating_add(pool.used_seconds);
            let day_bonus = pool
                .chore_bonus_minutes
                .saturating_add(pool.parent_bonus_minutes);
            total_bonus = total_bonus.saturating_add(day_bonus);
            daily_trend.push(DailyTrendPoint {
                local_date: pool.local_date.clone(),
                used_minutes: (pool.used_seconds / 60) as u32,
                banked_minutes: pool.banked_minutes,
                bonus_minutes: day_bonus,
            });
            for (app_name, &secs) in &pool.app_used_seconds {
                *app_secs.entry(app_name.clone()).or_insert(0) += secs;
            }
        }

        let start_bank = pools.first().map(|p| p.banked_minutes).unwrap_or(0);
        let end_bank = pools.last().map(|p| p.banked_minutes).unwrap_or(0);
        let time_bank_delta = end_bank as i32 - start_bank as i32;
        let total_screen_minutes = (total_secs / 60) as u32;
        let active_days = pools.iter().filter(|p| p.used_seconds > 0).count() as u32;
        let daily_average_minutes = if window_days > 0 {
            total_screen_minutes / window_days
        } else {
            0
        };
        household_total_screen_minutes =
            household_total_screen_minutes.saturating_add(total_screen_minutes);

        let mut top_apps: Vec<TopAppEntry> = app_secs
            .into_iter()
            .filter_map(|(app_name, secs)| {
                let mins = (secs / 60) as u32;
                if mins > 0 {
                    Some(TopAppEntry {
                        app_name,
                        minutes: mins,
                    })
                } else {
                    None
                }
            })
            .collect();
        top_apps.sort_by(|a, b| b.minutes.cmp(&a.minutes).then_with(|| a.app_name.cmp(&b.app_name)));
        top_apps.truncate(8);

        let mut kid_domains: BTreeMap<String, u64> = BTreeMap::new();
        let mut blocked_installs = 0u64;
        let mut tamper_events = 0u64;
        let mut alerts_by_severity = SeverityCounts::default();

        for ev in &events {
            if ev.profile_id.as_deref() != Some(prof.profile_id.as_str()) {
                continue;
            }
            if ev.event_kind == "WeeklyFamilyDigest" {
                continue;
            }
            match ev.severity {
                Severity::Critical => alerts_by_severity.critical += 1,
                Severity::High => alerts_by_severity.high += 1,
                Severity::Medium => alerts_by_severity.medium += 1,
                Severity::Low => alerts_by_severity.low += 1,
            }
            if ev.event_kind == "DnsBlocked" {
                if let Some(dom) = ev
                    .payload_json
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    *kid_domains.entry(dom.clone()).or_insert(0) += 1;
                    *household_domains.entry(dom).or_insert(0) += 1;
                }
            } else if ev.event_kind == "InstallBlocked" {
                blocked_installs += 1;
            } else if ev.event_kind == "TamperDetected" {
                tamper_events += 1;
            }
        }

        let mut top_blocked_domains: Vec<TopBlockedDomainEntry> = kid_domains
            .into_iter()
            .map(|(domain, count)| TopBlockedDomainEntry { domain, count })
            .collect();
        top_blocked_domains
            .sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
        top_blocked_domains.truncate(8);

        kids.push(KidWeeklyDigest {
            profile_id: prof.profile_id.clone(),
            display_name: prof.display_name.clone(),
            trust_mode: prof.trust_mode,
            total_screen_minutes,
            daily_average_minutes,
            active_days,
            start_bank_minutes: start_bank,
            end_bank_minutes: end_bank,
            time_bank_delta,
            total_bonus_minutes: total_bonus,
            daily_trend,
            top_apps,
            top_blocked_domains,
            blocked_installs,
            tamper_events,
            alerts_by_severity,
        });
    }

    let mut household_top_blocked_domains: Vec<TopBlockedDomainEntry> = household_domains
        .into_iter()
        .map(|(domain, count)| TopBlockedDomainEntry { domain, count })
        .collect();
    household_top_blocked_domains
        .sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    household_top_blocked_domains.truncate(10);

    let summary_text = format_digest_summary_text(
        &start_date,
        &end_date,
        window_days,
        household_total_screen_minutes,
        &kids,
    );

    Ok(WeeklyDigestReport {
        generated_at_epoch: now_epoch,
        window_days,
        start_date,
        end_date,
        kids,
        household_total_screen_minutes,
        household_top_blocked_domains,
        summary_text,
    })
}

fn format_digest_summary_text(
    start_date: &str,
    end_date: &str,
    window_days: u32,
    household_total_mins: u32,
    kids: &[KidWeeklyDigest],
) -> String {
    let mut lines = vec![format!(
        "TetherGuard {}-Day Family Digest ({} to {}) — Household Total: {}h {}m",
        window_days,
        start_date,
        end_date,
        household_total_mins / 60,
        household_total_mins % 60
    )];
    for kid in kids {
        let top_app = kid
            .top_apps
            .first()
            .map(|a| format!("{} ({}m)", a.app_name, a.minutes))
            .unwrap_or_else(|| "none".to_string());
        let top_dom = kid
            .top_blocked_domains
            .first()
            .map(|d| format!("{} ({}x)", d.domain, d.count))
            .unwrap_or_else(|| "none".to_string());
        let bank_sign = if kid.time_bank_delta >= 0 { "+" } else { "" };
        lines.push(format!(
            "- {}: {}h {}m total ({}m/day avg), bank {}m ({}{}m), top app: {}, top blocked: {}, high/crit alerts: {}",
            kid.display_name,
            kid.total_screen_minutes / 60,
            kid.total_screen_minutes % 60,
            kid.daily_average_minutes,
            kid.end_bank_minutes,
            bank_sign,
            kid.time_bank_delta,
            top_app,
            top_dom,
            kid.alerts_by_severity.high + kid.alerts_by_severity.critical
        ));
    }
    lines.join("\n")
}

/// Generate a Weekly Family Digest, persist its dispatch marker, and publish it on `EventBus`
/// (which fans out to Web UI live feeds and any explicitly enabled optional notification sinks).
pub fn dispatch_weekly_digest(
    state: &AppState,
    now_epoch: u64,
    days: u32,
) -> Result<WeeklyDigestReport, ServerError> {
    let (policy, _) = state.current_policy()?;
    let report = generate_weekly_digest(&state.store, &policy, now_epoch, days)?;
    let id = state.store.insert_alert_event(
        "guard-server",
        None,
        "WeeklyFamilyDigest",
        Severity::Low,
        Some("weekly_family_digest"),
        None,
        now_epoch,
        &json!({
            "summary": report.summary_text,
            "start_date": report.start_date,
            "end_date": report.end_date,
            "window_days": report.window_days,
            "household_total_screen_minutes": report.household_total_screen_minutes,
            "kids_count": report.kids.len(),
        }),
    )?;
    state.store.set_last_weekly_digest_epoch(now_epoch)?;
    state.event_bus.publish(ServerEvent::AlertRaised {
        id,
        machine_id: "guard-server".to_string(),
        profile_id: None,
        event_kind: "WeeklyFamilyDigest".to_string(),
        severity: Severity::Low,
        rule_id: Some("weekly_family_digest".to_string()),
        alert_id: None,
        summary: report.summary_text.clone(),
        created_at: now_epoch,
    });
    Ok(report)
}
