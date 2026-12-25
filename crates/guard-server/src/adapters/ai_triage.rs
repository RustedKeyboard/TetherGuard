use crate::adapters::meets_min_severity;
use crate::auth::now_unix_epoch;
use crate::config::AiTriageAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use guard_policy::Severity;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Topic-only structured safety triage output returned by a local Ollama model.
/// Raw conversation snippets are NEVER echoed or persisted in this struct.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiTriageAssessment {
    pub likely_false_positive: bool,
    pub topic_category: String,
    pub confidence: String,
    pub parent_summary: String,
}

/// Extract and validate an `AiTriageAssessment` from a local LLM JSON response (handling optional
/// markdown ```json code fences gracefully).
pub fn parse_triage_response(raw: &str) -> Result<AiTriageAssessment, ServerError> {
    let trimmed = raw.trim();
    let stripped = if let Some(rest) = trimmed.strip_prefix("```json") {
        rest.trim().strip_suffix("```").unwrap_or(rest).trim()
    } else if let Some(rest) = trimmed.strip_prefix("```") {
        rest.trim().strip_suffix("```").unwrap_or(rest).trim()
    } else {
        trimmed
    };
    let mut parsed: AiTriageAssessment = serde_json::from_str(stripped).map_err(|e| {
        ServerError::Adapter(format!("Local AI triage returned invalid JSON: {}", e))
    })?;
    parsed.topic_category = parsed.topic_category.trim().chars().take(64).collect();
    if parsed.topic_category.is_empty() {
        parsed.topic_category = "general_safety".to_string();
    }
    parsed.confidence = match parsed.confidence.trim().to_ascii_lowercase().as_str() {
        "high" => "high".to_string(),
        "medium" => "medium".to_string(),
        _ => "low".to_string(),
    };
    parsed.parent_summary = parsed.parent_summary.trim().chars().take(280).collect();
    if parsed.parent_summary.is_empty() {
        parsed.parent_summary = "Review parent alert context.".to_string();
    }
    Ok(parsed)
}

/// Call a local Ollama `/api/generate` endpoint to produce a topic-only triage assessment for an
/// escalated alert without persisting raw text.
pub async fn triage_alert_with_ollama(
    client: &reqwest::Client,
    cfg: &AiTriageAdapterConfig,
    rule_id: Option<&str>,
    severity: Severity,
    alert_summary: &str,
) -> Result<AiTriageAssessment, ServerError> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(ServerError::Adapter(
            "adapters.ai_triage.endpoint cannot be empty".to_string(),
        ));
    }
    let url = format!("{}/api/generate", base);
    let prompt = format!(
        "You are a privacy-preserving parental safety triage helper. \
Classify the alert metadata below and respond ONLY with a JSON object containing keys: \
\"likely_false_positive\" (boolean), \"topic_category\" (short snake_case tag), \
\"confidence\" (\"low\"|\"medium\"|\"high\"), and \"parent_summary\" (one neutral topic-only sentence, NEVER quote raw text or transcripts).\n\
rule_id: {}\nseverity: {:?}\nsummary: {}",
        rule_id.unwrap_or("unknown"),
        severity,
        alert_summary.chars().take(400).collect::<String>()
    );

    let resp = client
        .post(&url)
        .timeout(Duration::from_secs(cfg.timeout_secs.max(3)))
        .json(&json!({
            "model": cfg.model,
            "prompt": prompt,
            "stream": false,
            "format": "json"
        }))
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("Ollama triage HTTP call failed: {}", e)))?;

    if !resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "Ollama triage endpoint returned HTTP {}",
            resp.status()
        )));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| ServerError::Adapter(format!("Ollama triage response JSON error: {}", e)))?;
    let response_text = body
        .get("response")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ServerError::Adapter("Ollama response missing 'response' string field".to_string())
        })?;
    parse_triage_response(response_text)
}

/// Optional local AI triage worker (only spawned when `adapters.ai_triage.enabled = true`).
/// Listens for escalated `AlertTriggered` events and appends topic-only `AiTriageSummary` records.
pub async fn run_ai_triage_adapter(
    cfg: AiTriageAdapterConfig,
    state: AppState,
    shutdown: CancellationToken,
) {
    let rx = state.event_bus.subscribe();
    run_ai_triage_adapter_with_rx(cfg, state, rx, shutdown).await;
}

/// Variant accepting a pre-subscribed `EventBus` receiver so no events emitted immediately after
/// server startup are dropped before the spawned task's first poll.
pub async fn run_ai_triage_adapter_with_rx(
    cfg: AiTriageAdapterConfig,
    state: AppState,
    mut rx: tokio::sync::broadcast::Receiver<ServerEvent>,
    shutdown: CancellationToken,
) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(cfg.timeout_secs.max(3)))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            recv = rx.recv() => {
                let Ok(ServerEvent::AlertRaised {
                    id,
                    machine_id,
                    profile_id,
                    event_kind,
                    severity,
                    rule_id,
                    summary,
                    ..
                }) = recv
                else {
                    continue;
                };
                if event_kind != "AlertTriggered" || !meets_min_severity(severity, cfg.min_severity) {
                    continue;
                }
                match triage_alert_with_ollama(&client, &cfg, rule_id.as_deref(), severity, &summary).await {
                    Ok(assessment) => {
                        let now = now_unix_epoch();
                        let triage_summary = format!(
                            "[AI Triage: {} | {} confidence{}] {}",
                            assessment.topic_category,
                            assessment.confidence,
                            if assessment.likely_false_positive { " | likely false positive" } else { "" },
                            assessment.parent_summary
                        );
                        if let Ok(triage_id) = state.store.insert_alert_event(
                            &machine_id,
                            profile_id.as_deref(),
                            "AiTriageSummary",
                            Severity::Low,
                            rule_id.as_deref(),
                            None,
                            now,
                            &json!({
                                "source_alert_id": id,
                                "model": cfg.model,
                                "likely_false_positive": assessment.likely_false_positive,
                                "topic_category": assessment.topic_category,
                                "confidence": assessment.confidence,
                                "parent_summary": assessment.parent_summary,
                                "summary": triage_summary,
                            }),
                        ) {
                            state.event_bus.publish(ServerEvent::AlertRaised {
                                id: triage_id,
                                machine_id,
                                profile_id,
                                event_kind: "AiTriageSummary".to_string(),
                                severity: Severity::Low,
                                rule_id,
                                alert_id: None,
                                summary: triage_summary,
                                created_at: now,
                            });
                        }
                    }
                    Err(e) => {
                        tracing::warn!(alert_id = id, error = %e, "Optional local AI triage failed");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_raw_and_fenced_json_and_rejects_malformed() {
        let raw = r#"{"likely_false_positive":true,"topic_category":"homework_research","confidence":"HIGH","parent_summary":"Benign school assignment topic."}"#;
        let parsed = parse_triage_response(raw).expect("parse raw json");
        assert!(parsed.likely_false_positive);
        assert_eq!(parsed.topic_category, "homework_research");
        assert_eq!(parsed.confidence, "high");

        let fenced = "```json\n{\"likely_false_positive\":false,\"topic_category\":\"self_harm_risk\",\"confidence\":\"medium\",\"parent_summary\":\"Parent check-in recommended.\"}\n```";
        let parsed2 = parse_triage_response(fenced).expect("parse fenced json");
        assert!(!parsed2.likely_false_positive);
        assert_eq!(parsed2.topic_category, "self_harm_risk");

        assert!(parse_triage_response("not valid json at all").is_err());
    }
}
