pub mod adguard_home;
pub mod discord;
pub mod home_assistant;
pub mod push;

use crate::error::ServerError;
use crate::event_bus::{EventBus, ServerEvent};
use crate::state::AppState;
use async_trait::async_trait;
use guard_policy::Severity;
use std::sync::Arc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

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

        handles
    }
}
