use crate::actions::{
    execute_kid_action, resolve_approval_item, ActionActor, KidActionRequest,
    ResolveApprovalRequest,
};
use crate::adapters::{meets_min_severity, run_sink_loop, NotificationSink};
use crate::config::DiscordAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::{EventBus, ServerEvent};
use crate::state::AppState;
use crate::storage::{AlertEventRecord, ServerStore};
use async_trait::async_trait;
use axum::http::HeaderMap;
use guard_policy::Severity;
use serde_json::{json, Value};
use std::sync::Arc;
use tether_core::verify_ed25519_signature_hex;
use tokio_util::sync::CancellationToken;

/// Discord interactive button custom_id action parsed from `MESSAGE_COMPONENT` callbacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscordButtonAction {
    ApproveItem { alert_id: i64 },
    DenyItem { alert_id: i64 },
    LockKid { profile_id: String },
    Bonus30m { profile_id: String },
    HomeworkToggle { profile_id: String, enabled: bool },
}

/// Parse a TetherGuard Discord component `custom_id` (`tg:approve:<id>`, `tg:deny:<id>`,
/// or `tg:action:<profile_id>:<lock|bonus30|homework_on|homework_off>`).
pub fn parse_discord_custom_id(custom_id: &str) -> Option<DiscordButtonAction> {
    let parts: Vec<&str> = custom_id.trim().split(':').collect();
    match parts.as_slice() {
        ["tg", "approve", id_str] => id_str
            .parse::<i64>()
            .ok()
            .map(|alert_id| DiscordButtonAction::ApproveItem { alert_id }),
        ["tg", "deny", id_str] => id_str
            .parse::<i64>()
            .ok()
            .map(|alert_id| DiscordButtonAction::DenyItem { alert_id }),
        ["tg", "action", profile_id, "lock"] if !profile_id.trim().is_empty() => {
            Some(DiscordButtonAction::LockKid {
                profile_id: (*profile_id).to_string(),
            })
        }
        ["tg", "action", profile_id, "bonus30"] if !profile_id.trim().is_empty() => {
            Some(DiscordButtonAction::Bonus30m {
                profile_id: (*profile_id).to_string(),
            })
        }
        ["tg", "action", profile_id, "homework_on"] if !profile_id.trim().is_empty() => {
            Some(DiscordButtonAction::HomeworkToggle {
                profile_id: (*profile_id).to_string(),
                enabled: true,
            })
        }
        ["tg", "action", profile_id, "homework_off"] if !profile_id.trim().is_empty() => {
            Some(DiscordButtonAction::HomeworkToggle {
                profile_id: (*profile_id).to_string(),
                enabled: false,
            })
        }
        _ => None,
    }
}

const DISCORD_MAX_TIMESTAMP_SKEW_SECS: i64 = 300;
const DISCORD_REPLAY_RETENTION_SECS: u64 = 600;
const DISCORD_REPLAY_CACHE_MAX: usize = 4096;

/// Verify Discord's Ed25519 Interaction signature headers (`X-Signature-Ed25519` + `X-Signature-Timestamp`)
/// over `timestamp_bytes || raw_body_bytes` and enforce timestamp freshness (±5 minutes).
pub fn verify_discord_signature_at(
    public_key_hex: &str,
    signature_hex: &str,
    timestamp: &str,
    raw_body: &[u8],
    now_unix_secs: i64,
) -> Result<(), ServerError> {
    let pubkey = public_key_hex.trim();
    let sig = signature_hex.trim();
    let ts = timestamp.trim();
    if pubkey.is_empty() || sig.is_empty() || ts.is_empty() {
        return Err(ServerError::Unauthorized(
            "Missing Discord Ed25519 signature headers or public key".to_string(),
        ));
    }

    let ts_secs = ts.parse::<i64>().map_err(|_| {
        ServerError::Unauthorized("Discord interaction timestamp is stale or invalid".to_string())
    })?;
    if (now_unix_secs - ts_secs).abs() > DISCORD_MAX_TIMESTAMP_SKEW_SECS {
        return Err(ServerError::Unauthorized(
            "Discord interaction timestamp is stale or invalid".to_string(),
        ));
    }

    let pubkey_bytes = hex::decode(pubkey).map_err(|_| {
        ServerError::Unauthorized("Invalid hex in Discord Ed25519 public key".to_string())
    })?;

    let mut message = Vec::with_capacity(ts.len() + raw_body.len());
    message.extend_from_slice(ts.as_bytes());
    message.extend_from_slice(raw_body);

    verify_ed25519_signature_hex(&pubkey_bytes, &message, sig).map_err(|_| {
        ServerError::Unauthorized("Invalid Discord Ed25519 interaction signature".to_string())
    })
}

/// Verify Discord's Ed25519 Interaction signature headers against the current wall-clock time.
pub fn verify_discord_signature(
    public_key_hex: &str,
    signature_hex: &str,
    timestamp: &str,
    raw_body: &[u8],
) -> Result<(), ServerError> {
    verify_discord_signature_at(
        public_key_hex,
        signature_hex,
        timestamp,
        raw_body,
        crate::auth::now_unix_epoch() as i64,
    )
}

fn is_approval_event_kind(kind: &str) -> bool {
    matches!(
        kind,
        "BonusRequested" | "ChoreSubmitted" | "InstallBlocked" | "UsbBlocked" | "DnsBlocked"
    )
}

fn truncate_field(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", prefix)
}

fn extract_slang_gloss(payload: &Value) -> Option<String> {
    if let Some(s) = payload
        .get("slang_gloss")
        .or_else(|| payload.get("gloss"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(s.to_string());
    }
    if let Some(arr) = payload
        .get("slang_explanations")
        .or_else(|| payload.get("slang_matches"))
        .and_then(|v| v.as_array())
    {
        let mut lines = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                lines.push(s.to_string());
            } else if let Some(obj) = item.as_object() {
                let term = obj
                    .get("term")
                    .or_else(|| obj.get("token"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let gloss = obj
                    .get("gloss")
                    .or_else(|| obj.get("meaning"))
                    .or_else(|| obj.get("explanation"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !term.is_empty() && !gloss.is_empty() {
                    lines.push(format!("`{}` — {}", term, gloss));
                } else if !gloss.is_empty() {
                    lines.push(gloss.to_string());
                }
            }
        }
        if !lines.is_empty() {
            return Some(lines.join("\n"));
        }
    }
    None
}

/// Build the full Discord webhook JSON payload (formatted severity embed + optional snippet,
/// slang/emoji gloss, escalation metadata, and Approve/Deny interactive button components).
pub fn build_discord_webhook_payload(
    event: &ServerEvent,
    alert_record: Option<&AlertEventRecord>,
    include_components: bool,
) -> Option<Value> {
    match event {
        ServerEvent::AlertRaised {
            id,
            machine_id,
            profile_id,
            event_kind,
            severity,
            rule_id,
            summary,
            ..
        } => {
            let color = match severity {
                Severity::Critical => 0xDC2626u32,
                Severity::High => 0xEA580Cu32,
                Severity::Medium => 0xD97706u32,
                Severity::Low => 0x2563EBu32,
            };
            let mut fields = vec![
                json!({"name": "Machine", "value": machine_id, "inline": true}),
                json!({"name": "Severity", "value": format!("{:?}", severity), "inline": true}),
                json!({"name": "Kind", "value": event_kind, "inline": true}),
            ];
            if let Some(pid) = profile_id {
                fields.push(json!({"name": "Profile", "value": pid, "inline": true}));
            }
            if let Some(rid) = rule_id {
                fields.push(json!({"name": "Rule", "value": rid, "inline": true}));
            }

            if let Some(rec) = alert_record {
                let p = &rec.payload_json;
                if let Some(app) = p
                    .get("process_name")
                    .or_else(|| p.get("source_app"))
                    .or_else(|| p.get("app"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    fields.push(json!({
                        "name": "Source App",
                        "value": truncate_field(app, 256),
                        "inline": true
                    }));
                }

                if let Some(snippet) = p
                    .get("snippet")
                    .or_else(|| p.get("context_snippet"))
                    .or_else(|| p.get("matched_text"))
                    .or_else(|| p.get("matched_term"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    fields.push(json!({
                        "name": "Snippet",
                        "value": format!("```text\n{}\n```", truncate_field(snippet, 900)),
                        "inline": false
                    }));
                }

                if let Some(gloss) = extract_slang_gloss(p) {
                    fields.push(json!({
                        "name": "Slang / Emoji Gloss",
                        "value": truncate_field(&gloss, 1000),
                        "inline": false
                    }));
                }

                if let Some(escalation) = p
                    .get("escalation_reason")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    fields.push(json!({
                        "name": "Escalation",
                        "value": truncate_field(escalation, 512),
                        "inline": false
                    }));
                }

                if let Some(domain) = p
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    fields.push(json!({
                        "name": "Domain",
                        "value": truncate_field(domain, 256),
                        "inline": true
                    }));
                }

                if let Some(exe) = p
                    .get("exe_path")
                    .or_else(|| p.get("file_path"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    fields.push(json!({
                        "name": "Executable",
                        "value": format!("`{}`", truncate_field(exe, 400)),
                        "inline": false
                    }));
                }
            }

            let mut body = json!({
                "username": "TetherGuard",
                "embeds": [{
                    "title": format!("TetherGuard Alert: {}", event_kind),
                    "description": truncate_field(summary, 2000),
                    "color": color,
                    "fields": fields,
                    "footer": { "text": format!("Event #{}", id) }
                }]
            });

            if include_components {
                if is_approval_event_kind(event_kind) {
                    body["components"] = json!([{
                        "type": 1,
                        "components": [
                            {
                                "type": 2,
                                "style": 3,
                                "label": "Approve",
                                "custom_id": format!("tg:approve:{}", id)
                            },
                            {
                                "type": 2,
                                "style": 4,
                                "label": "Deny",
                                "custom_id": format!("tg:deny:{}", id)
                            }
                        ]
                    }]);
                } else if matches!(severity, Severity::High | Severity::Critical) {
                    if let Some(pid) = profile_id {
                        body["components"] = json!([{
                            "type": 1,
                            "components": [
                                {
                                    "type": 2,
                                    "style": 4,
                                    "label": "Lock Session Now",
                                    "custom_id": format!("tg:action:{}:lock", pid)
                                },
                                {
                                    "type": 2,
                                    "style": 2,
                                    "label": "Enable Homework Mode",
                                    "custom_id": format!("tg:action:{}:homework_on", pid)
                                }
                            ]
                        }]);
                    }
                }
            }

            Some(body)
        }
        ServerEvent::AccountDiscovered {
            machine_id,
            sid,
            username,
            profile_id,
        } => Some(json!({
            "username": "TetherGuard",
            "embeds": [{
                "title": "TetherGuard Account Event",
                "description": format!("Windows account '{}' ({}) on '{}'", username, sid, machine_id),
                "color": 0x0EA5E9u32,
                "fields": [{
                    "name": "Assigned Profile",
                    "value": profile_id.clone().unwrap_or_else(|| "Unassigned".to_string()),
                    "inline": true
                }]
            }]
        })),
        _ => None,
    }
}

/// `NotificationSink` implementation delivering severity-formatted embeds (with optional
/// snippet, slang gloss, and Approve/Deny action buttons) to a Discord webhook.
pub struct DiscordNotificationSink {
    client: reqwest::Client,
    webhook_url: String,
    cfg: DiscordAdapterConfig,
    store: Option<ServerStore>,
}

impl DiscordNotificationSink {
    pub fn new(client: reqwest::Client, webhook_url: String, cfg: DiscordAdapterConfig) -> Self {
        Self {
            client,
            webhook_url,
            cfg,
            store: None,
        }
    }

    pub fn with_store(
        client: reqwest::Client,
        webhook_url: String,
        cfg: DiscordAdapterConfig,
        store: ServerStore,
    ) -> Self {
        Self {
            client,
            webhook_url,
            cfg,
            store: Some(store),
        }
    }
}

#[async_trait]
impl NotificationSink for DiscordNotificationSink {
    fn name(&self) -> &'static str {
        "discord"
    }

    fn min_severity(&self) -> Severity {
        self.cfg.min_severity
    }

    fn accepts(&self, event: &ServerEvent) -> bool {
        match event {
            ServerEvent::AlertRaised {
                severity,
                event_kind,
                ..
            } => {
                if self.cfg.send_approval_requests && is_approval_event_kind(event_kind) {
                    return true;
                }
                meets_min_severity(*severity, self.cfg.min_severity)
            }
            ServerEvent::AccountDiscovered { .. } => self.cfg.send_approval_requests,
            _ => false,
        }
    }

    async fn notify(&self, event: &ServerEvent) -> Result<(), ServerError> {
        let record = match (event, &self.store) {
            (ServerEvent::AlertRaised { id, .. }, Some(store)) => {
                store.get_alert_event(*id).ok().flatten()
            }
            _ => None,
        };
        send_discord_webhook_enriched(
            &self.client,
            &self.webhook_url,
            event,
            record.as_ref(),
            self.cfg.send_approval_requests,
        )
        .await
    }
}

/// Format and POST a single `ServerEvent` to a Discord webhook URL (backwards-compatible helper).
pub async fn send_discord_webhook(
    client: &reqwest::Client,
    webhook_url: &str,
    event: &ServerEvent,
) -> Result<(), ServerError> {
    send_discord_webhook_enriched(client, webhook_url, event, None, true).await
}

/// Format and POST a `ServerEvent` enriched with its stored `AlertEventRecord` payload.
pub async fn send_discord_webhook_enriched(
    client: &reqwest::Client,
    webhook_url: &str,
    event: &ServerEvent,
    alert_record: Option<&AlertEventRecord>,
    include_components: bool,
) -> Result<(), ServerError> {
    let Some(body) = build_discord_webhook_payload(event, alert_record, include_components) else {
        return Ok(());
    };

    let resp = client
        .post(webhook_url)
        .json(&body)
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("Discord webhook request failed: {}", e)))?;

    if !resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "Discord webhook returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

/// Handle an inbound Discord Interactions webhook callback (`POST /api/v1/adapters/discord/interactions`),
/// verifying the Ed25519 signature and routing Approve/Deny/quick-action button clicks to the
/// unified server action & approval executor.
pub async fn handle_discord_interaction(
    state: &AppState,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> Result<Value, ServerError> {
    let cfg = &state.config.adapters.discord;
    if !cfg.enabled {
        return Err(ServerError::NotFound(
            "Discord adapter is disabled".to_string(),
        ));
    }

    let pubkey_hex = std::env::var(&cfg.interaction_public_key_env)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ServerError::Unauthorized(format!(
                "Discord interaction public key env '{}' is not configured",
                cfg.interaction_public_key_env
            ))
        })?;

    let sig_hex = headers
        .get("x-signature-ed25519")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ts = headers
        .get("x-signature-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    verify_discord_signature(&pubkey_hex, sig_hex, ts, raw_body)?;

    let payload: Value = serde_json::from_slice(raw_body)?;
    if let Some(interaction_id) = payload
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let now = crate::auth::now_unix_epoch();
        let cutoff = now.saturating_sub(DISCORD_REPLAY_RETENTION_SECS);
        let mut cache = state
            .discord_replay_cache
            .lock()
            .map_err(|_| ServerError::Internal("Discord replay cache mutex poisoned".to_string()))?;
        cache.retain(|_, &mut seen_at| seen_at >= cutoff);
        if cache.contains_key(interaction_id) {
            return Err(ServerError::Unauthorized(
                "Duplicate Discord interaction replay detected".to_string(),
            ));
        }
        if cache.len() >= DISCORD_REPLAY_CACHE_MAX {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, &seen_at)| seen_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            }
        }
        cache.insert(interaction_id.to_string(), now);
    }

    let interaction_type = payload.get("type").and_then(|v| v.as_u64()).unwrap_or(0);

    match interaction_type {
        // Discord PING verification handshake
        1 => Ok(json!({ "type": 1 })),
        // MESSAGE_COMPONENT (Approve / Deny / quick-action button click)
        3 => {
            let custom_id = payload
                .get("data")
                .and_then(|d| d.get("custom_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ServerError::BadRequest("Missing data.custom_id in Discord interaction".to_string())
                })?;

            let discord_user_id = payload
                .get("member")
                .and_then(|m| m.get("user"))
                .or_else(|| payload.get("user"))
                .and_then(|u| u.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let discord_username = payload
                .get("member")
                .and_then(|m| m.get("user"))
                .or_else(|| payload.get("user"))
                .and_then(|u| u.get("username"))
                .and_then(|v| v.as_str())
                .unwrap_or("DiscordParent");

            let allowed = !cfg.allowed_user_ids.is_empty()
                && cfg
                    .allowed_user_ids
                    .iter()
                    .any(|u| u.trim() == discord_user_id);
            if !allowed {
                let _ = state.record_audit(
                    "adapter:discord",
                    "Discord",
                    "discord_interaction_denied",
                    discord_user_id,
                    json!({
                        "discord_user_id": discord_user_id,
                        "custom_id": custom_id,
                    }),
                );
                return Err(ServerError::Forbidden(
                    "Discord user is not in adapters.discord.allowed_user_ids".to_string(),
                ));
            }

            let actor = ActionActor::new(
                format!("adapter:discord:{}", discord_user_id),
                format!("Discord ({})", discord_username),
            );

            let Some(action) = parse_discord_custom_id(custom_id) else {
                return Ok(discord_ephemeral_reply(format!(
                    "Unrecognized TetherGuard action '{}'.",
                    custom_id
                )));
            };

            let reply_text = match action {
                DiscordButtonAction::ApproveItem { alert_id } => {
                    match resolve_approval_item(
                        state,
                        &actor,
                        alert_id,
                        ResolveApprovalRequest {
                            decision: "approve".to_string(),
                            minutes: None,
                            duration_minutes: None,
                            permanent_whitelist: false,
                        },
                    )
                    .await
                    {
                        Ok(res) => format!(
                            "Approved item #{} ({}) via {}.",
                            alert_id,
                            res["event_kind"].as_str().unwrap_or("request"),
                            actor.display_name
                        ),
                        Err(e) => format!("Could not approve item #{}: {}", alert_id, e),
                    }
                }
                DiscordButtonAction::DenyItem { alert_id } => {
                    match resolve_approval_item(
                        state,
                        &actor,
                        alert_id,
                        ResolveApprovalRequest {
                            decision: "deny".to_string(),
                            minutes: None,
                            duration_minutes: None,
                            permanent_whitelist: false,
                        },
                    )
                    .await
                    {
                        Ok(res) => format!(
                            "Denied item #{} ({}) via {}.",
                            alert_id,
                            res["event_kind"].as_str().unwrap_or("request"),
                            actor.display_name
                        ),
                        Err(e) => format!("Could not deny item #{}: {}", alert_id, e),
                    }
                }
                DiscordButtonAction::LockKid { profile_id } => {
                    match execute_kid_action(
                        state,
                        &actor,
                        &profile_id,
                        KidActionRequest::Lock {
                            machine_id: None,
                            reason: Some(format!("Locked via {}", actor.display_name)),
                        },
                    )
                    .await
                    {
                        Ok(_) => format!("Locked '{}' via {}.", profile_id, actor.display_name),
                        Err(e) => format!("Lock failed for '{}': {}", profile_id, e),
                    }
                }
                DiscordButtonAction::Bonus30m { profile_id } => {
                    match execute_kid_action(
                        state,
                        &actor,
                        &profile_id,
                        KidActionRequest::GrantBonus {
                            minutes: 30,
                            machine_id: None,
                        },
                    )
                    .await
                    {
                        Ok(_) => format!(
                            "Granted +30m bonus to '{}' via {}.",
                            profile_id, actor.display_name
                        ),
                        Err(e) => format!("Bonus failed for '{}': {}", profile_id, e),
                    }
                }
                DiscordButtonAction::HomeworkToggle {
                    profile_id,
                    enabled,
                } => {
                    match execute_kid_action(
                        state,
                        &actor,
                        &profile_id,
                        KidActionRequest::ToggleHomework {
                            enabled,
                            machine_id: None,
                        },
                    )
                    .await
                    {
                        Ok(_) => format!(
                            "Homework mode {} for '{}' via {}.",
                            if enabled { "enabled" } else { "disabled" },
                            profile_id,
                            actor.display_name
                        ),
                        Err(e) => format!("Homework toggle failed for '{}': {}", profile_id, e),
                    }
                }
            };

            Ok(discord_ephemeral_reply(reply_text))
        }
        other => Err(ServerError::BadRequest(format!(
            "Unsupported Discord interaction type {}",
            other
        ))),
    }
}

fn discord_ephemeral_reply(content: String) -> Value {
    json!({
        "type": 4,
        "data": {
            "content": content,
            "flags": 64
        }
    })
}

/// Optional Discord webhook event-bus listener (only spawned when `adapters.discord.enabled = true`).
pub async fn run_discord_adapter(
    cfg: DiscordAdapterConfig,
    event_bus: EventBus,
    store: ServerStore,
    shutdown: CancellationToken,
) {
    let webhook_url = match std::env::var(&cfg.webhook_url_env) {
        Ok(u) if !u.trim().is_empty() => u.trim().to_string(),
        _ => {
            tracing::warn!(
                env_var = %cfg.webhook_url_env,
                "Discord adapter enabled but webhook URL env var is unset; idling"
            );
            return;
        }
    };

    let sink = Arc::new(DiscordNotificationSink::with_store(
        reqwest::Client::new(),
        webhook_url,
        cfg,
        store,
    ));
    run_sink_loop(sink, event_bus, shutdown).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tether_core::Ed25519SigningKey;

    #[test]
    fn discord_embed_includes_snippet_slang_gloss_and_components() {
        let ev = ServerEvent::AlertRaised {
            id: 42,
            machine_id: "KIDS-PC".to_string(),
            profile_id: Some("kid_leo".to_string()),
            event_kind: "AlertTriggered".to_string(),
            severity: Severity::Critical,
            rule_id: Some("self_harm_slang".to_string()),
            alert_id: Some("alert-42".to_string()),
            summary: "Critical self-harm phrase detected".to_string(),
            created_at: 1_700_000_000,
        };
        let record = AlertEventRecord {
            id: 42,
            machine_id: "KIDS-PC".to_string(),
            profile_id: Some("kid_leo".to_string()),
            event_kind: "AlertTriggered".to_string(),
            severity: Severity::Critical,
            rule_id: Some("self_harm_slang".to_string()),
            alert_id: Some("alert-42".to_string()),
            created_at: 1_700_000_000,
            acknowledged: false,
            acked_by: None,
            payload_json: json!({
                "source_app": "discord.exe",
                "snippet": "sample masked snippet context",
                "slang_explanations": [
                    { "term": "unalive", "gloss": "euphemism for suicide/self-harm" }
                ],
                "escalation_reason": "Matched Critical tier + late-night multiplier"
            }),
        };

        let payload = build_discord_webhook_payload(&ev, Some(&record), true)
            .expect("payload should build");
        assert_eq!(payload["embeds"][0]["color"], 0xDC2626u32);
        let fields = payload["embeds"][0]["fields"].as_array().expect("fields");
        assert!(fields.iter().any(|f| f["name"] == "Snippet"
            && f["value"].as_str().unwrap().contains("sample masked snippet context")));
        assert!(fields.iter().any(|f| f["name"] == "Slang / Emoji Gloss"
            && f["value"].as_str().unwrap().contains("euphemism for suicide")));
        assert!(fields.iter().any(|f| f["name"] == "Escalation"
            && f["value"].as_str().unwrap().contains("late-night multiplier")));
        assert_eq!(
            payload["components"][0]["components"][0]["custom_id"],
            "tg:action:kid_leo:lock"
        );
    }

    #[test]
    fn discord_approval_event_attaches_approve_and_deny_buttons() {
        let ev = ServerEvent::AlertRaised {
            id: 77,
            machine_id: "KIDS-PC".to_string(),
            profile_id: Some("kid_maya".to_string()),
            event_kind: "BonusRequested".to_string(),
            severity: Severity::Low,
            rule_id: None,
            alert_id: None,
            summary: "Maya requested 30 extra minutes".to_string(),
            created_at: 1_700_000_100,
        };
        let payload = build_discord_webhook_payload(&ev, None, true).expect("approval payload");
        let buttons = payload["components"][0]["components"]
            .as_array()
            .expect("buttons");
        assert_eq!(buttons.len(), 2);
        assert_eq!(buttons[0]["custom_id"], "tg:approve:77");
        assert_eq!(buttons[1]["custom_id"], "tg:deny:77");
    }

    #[test]
    fn discord_custom_id_parser_and_ed25519_verification() {
        assert_eq!(
            parse_discord_custom_id("tg:approve:123"),
            Some(DiscordButtonAction::ApproveItem { alert_id: 123 })
        );
        assert_eq!(
            parse_discord_custom_id("tg:deny:456"),
            Some(DiscordButtonAction::DenyItem { alert_id: 456 })
        );
        assert_eq!(
            parse_discord_custom_id("tg:action:kid_leo:bonus30"),
            Some(DiscordButtonAction::Bonus30m {
                profile_id: "kid_leo".to_string()
            })
        );
        assert_eq!(parse_discord_custom_id("invalid:foo"), None);

        let key = Ed25519SigningKey::generate().expect("ed25519 key");
        let now_ts = 1_700_000_123i64;
        let ts = now_ts.to_string();
        let body = br#"{"type":1}"#;
        let mut msg = ts.as_bytes().to_vec();
        msg.extend_from_slice(body);
        let sig = key.sign_hex(&msg);

        verify_discord_signature_at(&key.public_key_hex(), &sig, &ts, body, now_ts)
            .expect("valid Discord Ed25519 signature");
        assert!(verify_discord_signature_at(
            &key.public_key_hex(),
            &sig,
            &ts,
            br#"{"type":2}"#,
            now_ts
        )
        .is_err());
        assert!(verify_discord_signature_at(
            &key.public_key_hex(),
            &sig,
            &ts,
            body,
            now_ts + 301
        )
        .is_err());
    }
}
