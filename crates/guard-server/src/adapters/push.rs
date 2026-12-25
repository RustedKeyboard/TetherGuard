use crate::adapters::{meets_min_severity, run_sink_loop, NotificationSink};
use crate::config::PushAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::{EventBus, ServerEvent};
use async_trait::async_trait;
use guard_policy::Severity;
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// `NotificationSink` implementation for `ntfy`, UnifiedPush, and FCM HTTP push providers.
pub struct PushNotificationSink {
    client: reqwest::Client,
    cfg: PushAdapterConfig,
    auth_token: Option<String>,
}

impl PushNotificationSink {
    pub fn new(
        client: reqwest::Client,
        cfg: PushAdapterConfig,
        auth_token: Option<String>,
    ) -> Self {
        Self {
            client,
            cfg,
            auth_token,
        }
    }
}

#[async_trait]
impl NotificationSink for PushNotificationSink {
    fn name(&self) -> &'static str {
        "push"
    }

    fn min_severity(&self) -> Severity {
        self.cfg.min_severity
    }

    fn accepts(&self, event: &ServerEvent) -> bool {
        matches!(
            event,
            ServerEvent::AlertRaised { severity, .. } if meets_min_severity(*severity, self.cfg.min_severity)
        )
    }

    async fn notify(&self, event: &ServerEvent) -> Result<(), ServerError> {
        send_push_notification(&self.client, &self.cfg, self.auth_token.as_deref(), event).await
    }
}

/// Deliver a single alert event to an `ntfy`, `unifiedpush`, or `fcm` HTTP push endpoint.
pub async fn send_push_notification(
    client: &reqwest::Client,
    cfg: &PushAdapterConfig,
    auth_token: Option<&str>,
    event: &ServerEvent,
) -> Result<(), ServerError> {
    let ServerEvent::AlertRaised {
        machine_id,
        event_kind,
        severity,
        summary,
        ..
    } = event
    else {
        return Ok(());
    };

    if cfg.endpoint.trim().is_empty() {
        return Err(ServerError::Adapter(
            "Push adapter endpoint is empty".to_string(),
        ));
    }

    let title = format!("TetherGuard [{:?}] {}", severity, event_kind);
    let body_text = format!("{} — {}", machine_id, summary);
    let priority = match severity {
        Severity::Critical => "urgent",
        Severity::High => "high",
        Severity::Medium => "default",
        Severity::Low => "low",
    };

    let mut req = client.post(cfg.endpoint.trim());
    if let Some(tok) = auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.bearer_auth(tok);
    }

    let resp = match cfg.provider.trim().to_ascii_lowercase().as_str() {
        "ntfy" => req
            .header("Title", title)
            .header("Priority", priority)
            .header("Tags", "shield,warning")
            .body(body_text)
            .send()
            .await,
        "fcm" => req
            .json(&json!({
                "message": {
                    "notification": {
                        "title": title,
                        "body": body_text,
                    }
                }
            }))
            .send()
            .await,
        _ => req
            .json(&json!({
                "title": title,
                "message": body_text,
                "severity": format!("{:?}", severity),
                "machine_id": machine_id,
                "event_kind": event_kind,
            }))
            .send()
            .await,
    }
    .map_err(|e| ServerError::Adapter(format!("Push request failed: {}", e)))?;

    if !resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "Push endpoint returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

/// Optional push notification event-bus listener (only spawned when `adapters.push.enabled = true`).
pub async fn run_push_adapter(
    cfg: PushAdapterConfig,
    event_bus: EventBus,
    shutdown: CancellationToken,
) {
    if cfg.endpoint.trim().is_empty() {
        tracing::warn!("Push adapter enabled but endpoint is empty; idling");
        return;
    }

    let auth_token = std::env::var(&cfg.auth_token_env)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let sink = Arc::new(PushNotificationSink::new(
        reqwest::Client::new(),
        cfg,
        auth_token,
    ));
    run_sink_loop(sink, event_bus, shutdown).await;
}
