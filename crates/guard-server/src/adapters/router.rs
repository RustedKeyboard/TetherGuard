use crate::adapters::{collect_profile_enforcement_snapshots, ProfileEnforcementSnapshot};
use crate::config::RouterAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use guard_policy::PolicyDocument;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Computed pause/resume action for a mapped LAN device/rule controlled by a router adapter.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterDeviceAction {
    pub profile_id: String,
    pub label: String,
    pub mac_addresses: Vec<String>,
    pub rule_uuid: Option<String>,
    pub vlan_or_alias: Option<String>,
    pub should_pause: bool,
    pub reason: String,
}

/// Compute deterministic pause/resume actions for all configured router device mappings.
/// Respects `trust_mode`: Trust Mode profiles are never hard-paused at the router layer.
pub fn compute_router_pause_states(
    policy: &PolicyDocument,
    live_states: &BTreeMap<String, ProfileEnforcementSnapshot>,
    cfg: &RouterAdapterConfig,
) -> Vec<RouterDeviceAction> {
    let mut actions = Vec::new();
    for mapping in &cfg.device_mappings {
        let Some(profile) = policy.profile(&mapping.profile_id) else {
            continue;
        };
        let snap = live_states
            .get(&profile.profile_id)
            .copied()
            .unwrap_or_default();
        let (should_pause, reason) = if profile.trust_mode {
            (false, "Trust Mode active".to_string())
        } else if snap.remote_locked {
            (true, "Parent remote lock active".to_string())
        } else if snap.curfew_active {
            (true, "Curfew active".to_string())
        } else if snap.budget_exhausted {
            (true, "Daily pooled screen-time budget exhausted".to_string())
        } else {
            (false, "Allowed".to_string())
        };

        actions.push(RouterDeviceAction {
            profile_id: profile.profile_id.clone(),
            label: mapping.label.clone(),
            mac_addresses: mapping
                .mac_addresses
                .iter()
                .map(|m| m.trim().to_ascii_lowercase())
                .filter(|m| !m.is_empty())
                .collect(),
            rule_uuid: mapping
                .rule_uuid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            vlan_or_alias: mapping
                .vlan_or_alias
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            should_pause,
            reason,
        });
    }
    actions
}

/// Dispatch a single pause/resume action to the configured router provider (`unifi`, `opnsense`, or `openwrt`).
pub async fn sync_router_device_action(
    client: &reqwest::Client,
    cfg: &RouterAdapterConfig,
    api_key: Option<&str>,
    api_secret: Option<&str>,
    action: &RouterDeviceAction,
) -> Result<usize, ServerError> {
    let base = cfg.base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(ServerError::Adapter(
            "adapters.router.base_url cannot be empty".to_string(),
        ));
    }
    let provider = cfg.provider.trim().to_ascii_lowercase();
    match provider.as_str() {
        "unifi" => sync_unifi_action(client, base, &cfg.site, api_key, action).await,
        "opnsense" => sync_opnsense_action(client, base, api_key, api_secret, action).await,
        "openwrt" => sync_openwrt_action(client, base, api_key, action).await,
        other => Err(ServerError::Adapter(format!(
            "Unsupported router provider '{}' (expected 'unifi', 'opnsense', or 'openwrt')",
            other
        ))),
    }
}

async fn sync_unifi_action(
    client: &reqwest::Client,
    base: &str,
    site: &str,
    api_key: Option<&str>,
    action: &RouterDeviceAction,
) -> Result<usize, ServerError> {
    let clean_site = if site.trim().is_empty() {
        "default"
    } else {
        site.trim()
    };
    let url = format!("{}/api/s/{}/cmd/stamgr", base, clean_site);
    let cmd = if action.should_pause {
        "block-sta"
    } else {
        "unblock-sta"
    };
    let mut count = 0usize;
    for mac in &action.mac_addresses {
        let mut req = client.post(&url).json(&json!({
            "cmd": cmd,
            "mac": mac,
        }));
        if let Some(key) = api_key.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("X-API-KEY", key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ServerError::Adapter(format!("UniFi {} for '{}' failed: {}", cmd, mac, e)))?;
        if !resp.status().is_success() {
            return Err(ServerError::Adapter(format!(
                "UniFi {} for '{}' returned HTTP {}",
                cmd,
                mac,
                resp.status()
            )));
        }
        count += 1;
    }
    Ok(count)
}

async fn sync_opnsense_action(
    client: &reqwest::Client,
    base: &str,
    api_key: Option<&str>,
    api_secret: Option<&str>,
    action: &RouterDeviceAction,
) -> Result<usize, ServerError> {
    let Some(rule_uuid) = action.rule_uuid.as_deref() else {
        return Err(ServerError::Adapter(format!(
            "OPNsense router mapping '{}' requires rule_uuid",
            action.label
        )));
    };
    let enabled_flag = if action.should_pause { "1" } else { "0" };
    let toggle_url = format!(
        "{}/api/firewall/filter/toggleRule/{}/{}",
        base, rule_uuid, enabled_flag
    );
    let mut toggle_req = client.post(&toggle_url).json(&json!({}));
    if let Some(k) = api_key.map(str::trim).filter(|s| !s.is_empty()) {
        toggle_req = toggle_req.basic_auth(k, api_secret);
    }
    let resp = toggle_req.send().await.map_err(|e| {
        ServerError::Adapter(format!("OPNsense toggleRule '{}' failed: {}", rule_uuid, e))
    })?;
    if !resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "OPNsense toggleRule '{}' returned HTTP {}",
            rule_uuid,
            resp.status()
        )));
    }

    let apply_url = format!("{}/api/firewall/filter/apply", base);
    let mut apply_req = client.post(&apply_url).json(&json!({}));
    if let Some(k) = api_key.map(str::trim).filter(|s| !s.is_empty()) {
        apply_req = apply_req.basic_auth(k, api_secret);
    }
    let apply_resp = apply_req
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("OPNsense firewall apply failed: {}", e)))?;
    if !apply_resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "OPNsense firewall apply returned HTTP {}",
            apply_resp.status()
        )));
    }
    Ok(1)
}

async fn sync_openwrt_action(
    client: &reqwest::Client,
    base: &str,
    ubus_token: Option<&str>,
    action: &RouterDeviceAction,
) -> Result<usize, ServerError> {
    let section = action
        .rule_uuid
        .as_deref()
        .or(action.vlan_or_alias.as_deref())
        .ok_or_else(|| {
            ServerError::Adapter(format!(
                "OpenWrt router mapping '{}' requires rule_uuid or vlan_or_alias (UCI firewall section)",
                action.label
            ))
        })?;
    let token = ubus_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("00000000000000000000000000000000");
    let url = format!("{}/ubus", base);

    let set_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "call",
        "params": [
            token,
            "uci",
            "set",
            {
                "config": "firewall",
                "section": section,
                "values": {
                    "enabled": if action.should_pause { "1" } else { "0" }
                }
            }
        ]
    });
    let resp = client
        .post(&url)
        .json(&set_body)
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("OpenWrt ubus uci.set failed: {}", e)))?;
    if !resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "OpenWrt ubus uci.set returned HTTP {}",
            resp.status()
        )));
    }

    let commit_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "call",
        "params": [token, "uci", "commit", { "config": "firewall" }]
    });
    let commit_resp = client
        .post(&url)
        .json(&commit_body)
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("OpenWrt ubus uci.commit failed: {}", e)))?;
    if !commit_resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "OpenWrt ubus uci.commit returned HTTP {}",
            commit_resp.status()
        )));
    }
    Ok(1)
}

/// Optional router/firewall pause synchronizer (only spawned when `adapters.router.enabled = true`).
pub async fn run_router_adapter(
    cfg: RouterAdapterConfig,
    state: AppState,
    shutdown: CancellationToken,
) {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(cfg.accept_invalid_certs)
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let api_key = std::env::var(&cfg.api_key_env).ok();
    let api_secret = std::env::var(&cfg.api_secret_env).ok();
    let mut rx = state.event_bus.subscribe();
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.sync_interval_secs.max(15)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_paused_state: HashMap<(String, String), bool> = HashMap::new();

    async fn reconcile_once(
        client: &reqwest::Client,
        cfg: &RouterAdapterConfig,
        api_key: Option<&str>,
        api_secret: Option<&str>,
        state: &AppState,
        last_paused: &mut HashMap<(String, String), bool>,
    ) {
        let Ok((policy, _)) = state.current_policy() else {
            return;
        };
        let live_states = collect_profile_enforcement_snapshots(state, &policy).await;
        for action in compute_router_pause_states(&policy, &live_states, cfg) {
            let key = (action.profile_id.clone(), action.label.clone());
            if last_paused.get(&key).copied() == Some(action.should_pause) {
                continue;
            }
            match sync_router_device_action(client, cfg, api_key, api_secret, &action).await {
                Ok(_) => {
                    last_paused.insert(key, action.should_pause);
                }
                Err(e) => {
                    tracing::warn!(
                        provider = %cfg.provider,
                        label = %action.label,
                        error = %e,
                        "Router adapter sync failed"
                    );
                }
            }
        }
    }

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                reconcile_once(
                    &client,
                    &cfg,
                    api_key.as_deref(),
                    api_secret.as_deref(),
                    &state,
                    &mut last_paused_state,
                ).await;
            }
            recv = rx.recv() => {
                if matches!(
                    recv,
                    Ok(ServerEvent::PolicyUpdated { .. }) | Ok(ServerEvent::KidTelemetryUpdated { .. })
                ) {
                    reconcile_once(
                        &client,
                        &cfg,
                        api_key.as_deref(),
                        api_secret.as_deref(),
                        &state,
                        &mut last_paused_state,
                    ).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouterDeviceMapping;

    #[test]
    fn router_pause_planner_pauses_on_curfew_or_budget_and_respects_trust_mode() {
        let policy =
            PolicyDocument::from_json_str(include_str!("../../../../config/policy.example.json"))
                .expect("example policy");
        let cfg = RouterAdapterConfig {
            enabled: true,
            device_mappings: vec![
                RouterDeviceMapping {
                    profile_id: "kid_younger".to_string(),
                    label: "Switch".to_string(),
                    mac_addresses: vec!["AA:BB:CC:DD:EE:01".to_string()],
                    rule_uuid: None,
                    vlan_or_alias: None,
                },
                RouterDeviceMapping {
                    profile_id: "kid_older".to_string(),
                    label: "PS5".to_string(),
                    mac_addresses: vec!["AA:BB:CC:DD:EE:02".to_string()],
                    rule_uuid: None,
                    vlan_or_alias: None,
                },
            ],
            ..RouterAdapterConfig::default()
        };

        let mut states = BTreeMap::new();
        states.insert(
            "kid_younger".to_string(),
            ProfileEnforcementSnapshot {
                budget_exhausted: true,
                ..Default::default()
            },
        );
        states.insert(
            "kid_older".to_string(),
            ProfileEnforcementSnapshot {
                curfew_active: true,
                budget_exhausted: true,
                ..Default::default()
            },
        );

        let actions = compute_router_pause_states(&policy, &states, &cfg);
        assert_eq!(actions.len(), 2);
        assert!(actions[0].should_pause);
        assert_eq!(actions[0].mac_addresses, vec!["aa:bb:cc:dd:ee:01"]);
        // kid_older has trust_mode: true -> never hard-paused at the router layer.
        assert!(!actions[1].should_pause);
    }
}
