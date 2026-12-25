pub mod adguard_home;
pub mod ai_triage;
pub mod discord;
pub mod home_assistant;
pub mod push;
pub mod router;

use crate::error::ServerError;
use crate::event_bus::{EventBus, ServerEvent};
use crate::state::AppState;
use crate::tunnel_server::current_local_date_str;
use async_trait::async_trait;
use guard_policy::{
    evaluate_budget, evaluate_curfew, is_homework_mode_active, LocalDate, LocalDateTime,
    LocalTime, PolicyDocument, Severity,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Live per-profile enforcement state shared across optional LAN/router adapters
/// (AdGuard Home live schedule sync and UniFi/OPNsense/OpenWrt device pause adapters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfileEnforcementSnapshot {
    pub curfew_active: bool,
    pub homework_active: bool,
    pub budget_exhausted: bool,
    pub remote_locked: bool,
}

/// Compute live per-profile enforcement snapshots from active policy schedules, pooled daily budget
/// rows, live agent telemetry, and parent remote-lock state.
pub async fn collect_profile_enforcement_snapshots(
    state: &AppState,
    policy: &PolicyDocument,
) -> BTreeMap<String, ProfileEnforcementSnapshot> {
    let now_utc = time::OffsetDateTime::now_utc();
    let date_str = current_local_date_str();
    let local_date = LocalDate::parse(&date_str).unwrap_or_else(|_| {
        LocalDate::new(now_utc.year(), now_utc.month() as u8, now_utc.day()).expect("valid date")
    });
    let local_dt = LocalDateTime::new(
        local_date,
        LocalTime::new(now_utc.hour(), now_utc.minute()).expect("valid time"),
    );
    let live_map = state.live_kid_statuses.read().await.clone();

    let mut out = BTreeMap::new();
    for prof in &policy.profiles {
        let mut snap = ProfileEnforcementSnapshot {
            curfew_active: !evaluate_curfew(prof, local_dt).allowed,
            homework_active: is_homework_mode_active(prof, local_dt),
            budget_exhausted: false,
            remote_locked: state.is_remote_lock_active(&prof.profile_id),
        };

        if let Ok(Some(pool)) = state
            .store
            .get_profile_daily_pool(&prof.profile_id, &date_str)
        {
            let eval = evaluate_budget(
                &policy.defaults,
                prof,
                local_date,
                &pool.to_budget_state(),
            );
            if eval.remaining_minutes == 0 {
                snap.budget_exhausted = true;
            }
        }

        for statuses in live_map.values() {
            for st in statuses {
                if st.profile_id == prof.profile_id {
                    snap.curfew_active |= st.curfew_active;
                    snap.homework_active |= st.homework_mode_active;
                    if st.remaining_minutes == 0 {
                        snap.budget_exhausted = true;
                    }
                }
            }
        }

        out.insert(prof.profile_id.clone(), snap);
    }
    out
}

/// Numeric rank for severity threshold comparisons (`Low < Medium < High < Critical`).
pub fn severity_rank(sev: Severity) -> u8 {
    match sev {
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

pub fn meets_min_severity(actual: Severity, min_required: Severity) -> bool {
    severity_rank(actual) >= severity_rank(min_required)
}

/// Pluggable async notification sink abstraction for `ntfy`, UnifiedPush, FCM, Discord webhooks,
/// and future external notification backends.
#[async_trait]
pub trait NotificationSink: Send + Sync {
    /// Human-readable adapter identifier (e.g. `"discord"`, `"push:ntfy"`).
    fn name(&self) -> &'static str;

    /// Minimum alert severity required to deliver `ServerEvent::AlertRaised`.
    fn min_severity(&self) -> Severity;

    /// Optional filter allowing a sink to accept non-alert events (e.g., `AccountDiscovered`).
    fn accepts(&self, event: &ServerEvent) -> bool {
        match event {
            ServerEvent::AlertRaised { severity, .. } => {
                meets_min_severity(*severity, self.min_severity())
            }
            _ => false,
        }
    }

    /// Deliver a single event to this sink.
    async fn notify(&self, event: &ServerEvent) -> Result<(), ServerError>;
}

/// Generic event-bus fan-out loop that delivers matching `ServerEvent`s to any `NotificationSink`.
pub async fn run_sink_loop(
    sink: Arc<dyn NotificationSink>,
    event_bus: EventBus,
    shutdown: CancellationToken,
) {
    let mut rx = event_bus.subscribe();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if sink.accepts(&ev) {
                            if let Err(e) = sink.notify(&ev).await {
                                tracing::warn!(
                                    sink = sink.name(),
                                    error = %e,
                                    "NotificationSink delivery failed"
                                );
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

/// Manages strictly optional, disabled-by-default external notification/integration adapters.
pub struct AdapterManager;

impl AdapterManager {
    /// Spawn background tasks ONLY for adapters explicitly enabled (`enabled = true`) in `ServerConfig`.
    pub fn spawn_enabled(state: AppState, shutdown: CancellationToken) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();

        if state.config.adapters.discord.enabled {
            let cfg = state.config.adapters.discord.clone();
            let bus = state.event_bus.clone();
            let store = state.store.clone();
            let sd = shutdown.child_token();
            handles.push(tokio::spawn(async move {
                discord::run_discord_adapter(cfg, bus, store, sd).await;
            }));
        }

        if state.config.adapters.push.enabled {
            let cfg = state.config.adapters.push.clone();
            let bus = state.event_bus.clone();
            let sd = shutdown.child_token();
            handles.push(tokio::spawn(async move {
                push::run_push_adapter(cfg, bus, sd).await;
            }));
        }

        if state.config.adapters.adguard_home.enabled {
            let cfg = state.config.adapters.adguard_home.clone();
            let st = state.clone();
            let sd = shutdown.child_token();
            handles.push(tokio::spawn(async move {
                adguard_home::run_adguard_home_adapter(cfg, st, sd).await;
            }));
        }

        if state.config.adapters.home_assistant.enabled {
            let cfg = state.config.adapters.home_assistant.clone();
            let st = state.clone();
            let sd = shutdown.child_token();
            handles.push(tokio::spawn(async move {
                home_assistant::run_home_assistant_adapter(cfg, st, sd).await;
            }));
        }

        if state.config.adapters.router.enabled {
            let cfg = state.config.adapters.router.clone();
            let st = state.clone();
            let sd = shutdown.child_token();
            handles.push(tokio::spawn(async move {
                router::run_router_adapter(cfg, st, sd).await;
            }));
        }

        if state.config.adapters.ai_triage.enabled {
            let cfg = state.config.adapters.ai_triage.clone();
            let rx = state.event_bus.subscribe();
            let st = state.clone();
            let sd = shutdown.child_token();
            handles.push(tokio::spawn(async move {
                ai_triage::run_ai_triage_adapter_with_rx(cfg, st, rx, sd).await;
            }));
        }

        handles
    }
}
