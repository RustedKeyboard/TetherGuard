use crate::adapters::{meets_min_severity, run_sink_loop, NotificationSink};
use crate::auth::now_unix_epoch;
use crate::config::PushAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::{EventBus, ServerEvent};
use crate::storage::ServerStore;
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

/// Build the structured `tetherguard_push_v1` JSON payload delivered to paired mobile devices
/// registered via `POST /api/v1/auth/push-token` (UnifiedPush / self-hosted `ntfy`).
pub fn build_device_push_payload(event: &ServerEvent) -> Option<serde_json::Value> {
    let ServerEvent::AlertRaised {
        id,
        machine_id,
        profile_id,
        event_kind,
        severity,
        rule_id,
        alert_id,
        summary,
        created_at,
    } = event
    else {
        return None;
    };
    Some(json!({
        "schema": "tetherguard_push_v1",
        "id": id,
        "alert_id": alert_id,
        "machine_id": machine_id,
        "profile_id": profile_id,
        "event_kind": event_kind,
        "severity": format!("{:?}", severity),
        "rule_id": rule_id,
        "summary": summary,
        "created_at": created_at,
    }))
}

/// Fan out live `AlertRaised` events to mobile devices registered via `/api/v1/auth/push-token`.
/// Zero outbound requests are made when no active push tokens are registered.
pub async fn run_registered_device_push_loop(
    store: ServerStore,
    event_bus: EventBus,
    shutdown: CancellationToken,
) {
    let client = reqwest::Client::new();
    let mut rx = event_bus.subscribe();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        let Some(payload) = build_device_push_payload(&ev) else {
                            continue;
                        };
                        let tokens = match store.list_active_push_tokens(now_unix_epoch()) {
                            Ok(t) => t,
                            Err(e) => {
                                tracing::warn!(error = %e, "Failed to load active push tokens");
                                continue;
                            }
                        };
                        if tokens.is_empty() {
                            continue;
                        }
                        let body = payload.to_string();
                        for tok in tokens {
                            let res = client
                                .post(tok.endpoint.trim())
                                .header("Content-Type", "application/json")
                                .body(body.clone())
                                .send()
                                .await;
                            match res {
                                Ok(resp) if resp.status().is_success() => {}
                                Ok(resp) => {
                                    tracing::warn!(
                                        parent_id = %tok.parent_id,
                                        provider = %tok.provider,
                                        status = %resp.status(),
                                        "Device push delivery returned non-success status"
                                    );
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        parent_id = %tok.parent_id,
                                        provider = %tok.provider,
                                        error = %e,
                                        "Device push delivery failed"
                                    );
                                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SessionRecord;
    use tether_core::{MasterKey, MasterKeySource};

    #[test]
    fn builds_device_push_payload_and_cascades_revocation() {
        let ev = ServerEvent::AlertRaised {
            id: 42,
            machine_id: "pc-win".to_string(),
            profile_id: Some("leo".to_string()),
            event_kind: "KidFlagged".to_string(),
            severity: Severity::Critical,
            rule_id: Some("flag".to_string()),
            alert_id: Some("al-42".to_string()),
            summary: "Kid flagged suspicious DM".to_string(),
            created_at: 1_760_000_000,
        };
        let payload = build_device_push_payload(&ev).expect("AlertRaised payload");
        assert_eq!(payload["schema"], "tetherguard_push_v1");
        assert_eq!(payload["id"], 42);
        assert_eq!(payload["alert_id"], "al-42");
        assert_eq!(payload["severity"], "Critical");
        assert_eq!(payload["event_kind"], "KidFlagged");
        assert!(build_device_push_payload(&ServerEvent::RulesUpdated {
            updated_by: "Mom".to_string(),
            rule_count: 1,
        })
        .is_none());

        let tmp = std::env::temp_dir().join(format!("tg-push-test-{}", uuid::Uuid::new_v4()));
        let db = tmp.join("test.db");
        let snaps = tmp.join("snaps");
        let key = MasterKey::from_raw_bytes([7u8; 32], MasterKeySource::Memory);
        let store = ServerStore::open(&db, &snaps, key).expect("open store");

        store
            .insert_session(&SessionRecord {
                token_sha256: "tokhash1".to_string(),
                parent_id: "mom".to_string(),
                device_label: "Pixel 9".to_string(),
                created_at: 100,
                expires_at: 10_000,
                revoked: false,
            })
            .expect("insert session");
        store
            .upsert_push_token(
                "tokhash1",
                "mom",
                "unifiedpush",
                "https://ntfy.example.com/up123",
                100,
            )
            .expect("upsert push token");

        let active = store.list_active_push_tokens(200).expect("list active");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].endpoint, "https://ntfy.example.com/up123");

        // Revoking the session removes its push token automatically.
        assert!(store.revoke_session_returning_changed("tokhash1").unwrap());
        let after_revoke = store.list_active_push_tokens(200).expect("list after revoke");
        assert!(after_revoke.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
