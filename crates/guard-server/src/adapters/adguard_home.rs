use crate::adapters::{collect_profile_enforcement_snapshots, ProfileEnforcementSnapshot};
use crate::config::AdGuardHomeAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use guard_policy::PolicyDocument;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const MANAGED_RULES_BEGIN: &str = "# tetherguard:begin";
pub const MANAGED_RULES_END: &str = "# tetherguard:end";

/// Per-kid LAN client synchronization payload for AdGuard Home (`/control/clients/{add,update}`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdGuardClientSync {
    pub profile_id: String,
    pub client_name: String,
    pub ids: Vec<String>,
    pub blocked_services: Vec<String>,
    pub safe_search_enabled: bool,
}

/// Complete deterministic synchronization plan computed from `PolicyDocument` and `AdGuardHomeAdapterConfig`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdGuardSyncPlan {
    pub global_blocked_services: Vec<String>,
    pub clients: Vec<AdGuardClientSync>,
    pub managed_custom_rules: Vec<String>,
}

/// Summary returned after syncing AdGuard Home over HTTP.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdGuardSyncReport {
    pub global_blocked_services: Vec<String>,
    pub clients_synced: usize,
    pub managed_rules_count: usize,
    pub rules_updated: bool,
}

fn normalize_domain(raw: &str) -> Option<String> {
    let d = raw
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty() || d.contains(char::is_whitespace) {
        None
    } else {
        Some(d)
    }
}

/// Compute the sorted list of service bundle IDs disabled by at least one kid profile.
pub fn compute_blocked_services(policy: &PolicyDocument) -> Vec<String> {
    let mut blocked = BTreeSet::new();
    for profile in &policy.profiles {
        for (service_id, enabled) in &profile.dns.enabled_services {
            if !*enabled {
                blocked.insert(service_id.clone());
            }
        }
    }
    blocked.into_iter().collect()
}

/// Compute the full per-kid AdGuard Home synchronization plan:
/// - Per-kid persistent clients (when `cfg.client_mappings` are configured) with per-kid `blocked_services`
///   and `safe_search_enabled`
/// - Deterministic custom AdGuard filtering rules (`||domain^$client='...'` / `@@||domain^$client='...'`
///   or global `||domain^` / `@@||domain^` when no client mappings are configured) wrapped in
///   `# tetherguard:begin` .. `# tetherguard:end` markers.
pub fn compute_adguard_sync_plan(
    policy: &PolicyDocument,
    cfg: &AdGuardHomeAdapterConfig,
) -> AdGuardSyncPlan {
    compute_adguard_sync_plan_with_states(policy, cfg, &BTreeMap::new())
}

/// Compute the full per-kid AdGuard Home synchronization plan incorporating live per-profile
/// curfew, Homework Mode, and pooled budget exhaustion states (when `cfg.sync_live_schedules` is true).
pub fn compute_adguard_sync_plan_with_states(
    policy: &PolicyDocument,
    cfg: &AdGuardHomeAdapterConfig,
    live_states: &BTreeMap<String, ProfileEnforcementSnapshot>,
) -> AdGuardSyncPlan {
    let global_blocked_services = compute_blocked_services(policy);
    let mut clients = Vec::new();
    let mut rule_lines = BTreeSet::new();

    if !cfg.client_mappings.is_empty() {
        for mapping in &cfg.client_mappings {
            let client_name = mapping.client_name.trim();
            if client_name.is_empty() || mapping.ids.is_empty() {
                continue;
            }
            let Some(profile) = policy.profile(&mapping.profile_id) else {
                continue;
            };
            let live = if cfg.sync_live_schedules {
                live_states
                    .get(&profile.profile_id)
                    .copied()
                    .unwrap_or_default()
            } else {
                ProfileEnforcementSnapshot::default()
            };
            let mut blocked_services = BTreeSet::new();
            let mut blocked_domains = BTreeSet::new();
            let mut allowed_domains = BTreeSet::new();
            let mut block_all_for_client = false;

            let pause_client = !profile.trust_mode
                && (live.curfew_active || live.budget_exhausted || live.remote_locked);
            let homework_restrict = !profile.trust_mode && !pause_client && live.homework_active;

            if pause_client {
                // Curfew or depleted daily budget -> block all services and wildcard-block client DNS
                // (retaining explicit custom_allow exceptions).
                block_all_for_client = true;
                for svc_id in profile.dns.enabled_services.keys() {
                    blocked_services.insert(svc_id.clone());
                }
                for dom in &profile.dns.custom_allow {
                    if let Some(norm) = normalize_domain(dom) {
                        allowed_domains.insert(norm);
                    }
                }
            } else if homework_restrict {
                // Homework Mode -> allow ONLY homework_mode allowed_service_bundles, allowed_domains, and custom_allow.
                block_all_for_client = true;
                for svc_id in profile.dns.enabled_services.keys() {
                    let allowed_in_hw = profile
                        .homework_mode
                        .allowed_service_bundles
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(svc_id));
                    if allowed_in_hw {
                        if let Some(bundle_domains) = policy.service_bundles.get(svc_id) {
                            for dom in bundle_domains {
                                if let Some(norm) = normalize_domain(dom) {
                                    allowed_domains.insert(norm);
                                }
                            }
                        }
                    } else {
                        blocked_services.insert(svc_id.clone());
                    }
                }
                for dom in &profile.homework_mode.allowed_domains {
                    if let Some(norm) = normalize_domain(dom) {
                        allowed_domains.insert(norm);
                    }
                }
                for dom in &profile.dns.custom_allow {
                    if let Some(norm) = normalize_domain(dom) {
                        allowed_domains.insert(norm);
                    }
                }
            } else {
                for (svc_id, enabled) in &profile.dns.enabled_services {
                    if !*enabled {
                        blocked_services.insert(svc_id.clone());
                        if let Some(bundle_domains) = policy.service_bundles.get(svc_id) {
                            for dom in bundle_domains {
                                if let Some(norm) = normalize_domain(dom) {
                                    blocked_domains.insert(norm);
                                }
                            }
                        }
                    }
                }
                for dom in &profile.dns.custom_block {
                    if let Some(norm) = normalize_domain(dom) {
                        blocked_domains.insert(norm);
                    }
                }
                for dom in &profile.dns.custom_allow {
                    if let Some(norm) = normalize_domain(dom) {
                        allowed_domains.insert(norm);
                    }
                }
                for allow in &allowed_domains {
                    blocked_domains.remove(allow);
                }
            }

            let escaped_client = client_name.replace('\'', "");
            if block_all_for_client {
                rule_lines.insert(format!("||*^$client='{}'", escaped_client));
            }
            for dom in &blocked_domains {
                rule_lines.insert(format!("||{}^$client='{}'", dom, escaped_client));
            }
            for dom in &allowed_domains {
                rule_lines.insert(format!("@@||{}^$client='{}'", dom, escaped_client));
            }

            clients.push(AdGuardClientSync {
                profile_id: profile.profile_id.clone(),
                client_name: client_name.to_string(),
                ids: mapping
                    .ids
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                blocked_services: blocked_services.into_iter().collect(),
                safe_search_enabled: profile.dns.safe_search_enforced,
            });
        }
    } else {
        let mut global_block_domains = BTreeSet::new();
        let mut global_allow_domains = BTreeSet::new();
        for profile in &policy.profiles {
            for dom in &profile.dns.custom_block {
                if let Some(norm) = normalize_domain(dom) {
                    global_block_domains.insert(norm);
                }
            }
            for dom in &profile.dns.custom_allow {
                if let Some(norm) = normalize_domain(dom) {
                    global_allow_domains.insert(norm);
                }
            }
        }
        for allow in &global_allow_domains {
            global_block_domains.remove(allow);
        }
        for dom in &global_block_domains {
            rule_lines.insert(format!("||{}^", dom));
        }
        for dom in &global_allow_domains {
            rule_lines.insert(format!("@@||{}^", dom));
        }
    }

    let managed_custom_rules = if rule_lines.is_empty() {
        Vec::new()
    } else {
        let mut out = Vec::with_capacity(rule_lines.len() + 2);
        out.push(MANAGED_RULES_BEGIN.to_string());
        out.extend(rule_lines);
        out.push(MANAGED_RULES_END.to_string());
        out
    };

    AdGuardSyncPlan {
        global_blocked_services,
        clients,
        managed_custom_rules,
    }
}

/// Splice TetherGuard's `# tetherguard:begin`..`# tetherguard:end` block into AdGuard Home's
/// existing user filtering rules while preserving every unrelated user-authored rule verbatim.
pub fn merge_managed_user_rules(
    existing_rules: &[String],
    managed_rules: &[String],
) -> Vec<String> {
    let mut merged = Vec::new();
    let mut in_managed_block = false;
    for line in existing_rules {
        let trimmed = line.trim();
        if trimmed == MANAGED_RULES_BEGIN {
            in_managed_block = true;
            continue;
        }
        if trimmed == MANAGED_RULES_END {
            in_managed_block = false;
            continue;
        }
        if !in_managed_block {
            merged.push(line.clone());
        }
    }
    if !managed_rules.is_empty() {
        merged.extend(managed_rules.iter().cloned());
    }
    merged
}

fn apply_basic_auth(
    req: reqwest::RequestBuilder,
    username: Option<&str>,
    password: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(u) = username.map(str::trim).filter(|s| !s.is_empty()) {
        req.basic_auth(u, password)
    } else {
        req
    }
}

/// Push the active blocked service IDs to AdGuard Home via `POST /control/blocked_services/set`.
pub async fn sync_adguard_blocked_services(
    client: &reqwest::Client,
    base_url: &str,
    username: Option<&str>,
    password: Option<&str>,
    policy: &PolicyDocument,
) -> Result<Vec<String>, ServerError> {
    let services = compute_blocked_services(policy);
    let url = format!(
        "{}/control/blocked_services/set",
        base_url.trim().trim_end_matches('/')
    );
    let req = apply_basic_auth(client.post(&url).json(&services), username, password);
    let resp = req
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("AdGuard Home sync failed: {}", e)))?;
    if !resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "AdGuard Home returned HTTP {}",
            resp.status()
        )));
    }
    Ok(services)
}

/// Mirror per-kid service blocks and custom domain filtering rules to an external AdGuard Home
/// instance for non-Windows LAN devices (consoles, TVs, tablets).
pub async fn sync_adguard_home(
    client: &reqwest::Client,
    cfg: &AdGuardHomeAdapterConfig,
    username: Option<&str>,
    password: Option<&str>,
    policy: &PolicyDocument,
) -> Result<AdGuardSyncReport, ServerError> {
    sync_adguard_home_with_states(client, cfg, username, password, policy, &BTreeMap::new()).await
}

/// Mirror per-kid service blocks, custom domain filtering rules, and live curfew/Homework/budget
/// states to an external AdGuard Home instance for non-desktop LAN devices.
pub async fn sync_adguard_home_with_states(
    client: &reqwest::Client,
    cfg: &AdGuardHomeAdapterConfig,
    username: Option<&str>,
    password: Option<&str>,
    policy: &PolicyDocument,
    live_states: &BTreeMap<String, ProfileEnforcementSnapshot>,
) -> Result<AdGuardSyncReport, ServerError> {
    let base = cfg.base_url.trim().trim_end_matches('/');
    let plan = compute_adguard_sync_plan_with_states(policy, cfg, live_states);

    // 1. Sync per-kid clients when mappings are configured, otherwise sync global blocked_services.
    let mut clients_synced = 0usize;
    if plan.clients.is_empty() {
        let url = format!("{}/control/blocked_services/set", base);
        let resp = apply_basic_auth(
            client.post(&url).json(&plan.global_blocked_services),
            username,
            password,
        )
        .send()
        .await
        .map_err(|e| ServerError::Adapter(format!("AdGuard Home blocked_services sync failed: {}", e)))?;
        if !resp.status().is_success() {
            return Err(ServerError::Adapter(format!(
                "AdGuard Home /control/blocked_services/set returned HTTP {}",
                resp.status()
            )));
        }
    } else {
        let list_url = format!("{}/control/clients", base);
        let list_resp = apply_basic_auth(client.get(&list_url), username, password)
            .send()
            .await
            .map_err(|e| ServerError::Adapter(format!("AdGuard Home GET /control/clients failed: {}", e)))?;
        if !list_resp.status().is_success() {
            return Err(ServerError::Adapter(format!(
                "AdGuard Home /control/clients returned HTTP {}",
                list_resp.status()
            )));
        }
        let existing_json: Value = list_resp
            .json()
            .await
            .map_err(|e| ServerError::Adapter(format!("AdGuard Home /control/clients JSON error: {}", e)))?;
        let existing_names: HashSet<String> = existing_json
            .get("clients")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| c.get("name").and_then(|n| n.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        for c in &plan.clients {
            let client_data = json!({
                "name": c.client_name,
                "ids": c.ids,
                "use_global_settings": false,
                "filtering_enabled": true,
                "safebrowsing_enabled": true,
                "safesearch": {
                    "enabled": c.safe_search_enabled
                },
                "use_global_blocked_services": false,
                "blocked_services": c.blocked_services,
                "upstreams": []
            });

            let (url, body) = if existing_names.contains(&c.client_name) {
                (
                    format!("{}/control/clients/update", base),
                    json!({
                        "name": c.client_name,
                        "data": client_data
                    }),
                )
            } else {
                (format!("{}/control/clients/add", base), client_data)
            };

            let resp = apply_basic_auth(client.post(&url).json(&body), username, password)
                .send()
                .await
                .map_err(|e| {
                    ServerError::Adapter(format!(
                        "AdGuard Home client sync for '{}' failed: {}",
                        c.client_name, e
                    ))
                })?;
            if !resp.status().is_success() {
                return Err(ServerError::Adapter(format!(
                    "AdGuard Home client sync for '{}' returned HTTP {}",
                    c.client_name,
                    resp.status()
                )));
            }
            clients_synced += 1;
        }
    }

    // 2. Sync custom domain filtering rules safely (preserving user rules outside TetherGuard markers).
    let status_url = format!("{}/control/filtering/status", base);
    let status_resp = apply_basic_auth(client.get(&status_url), username, password)
        .send()
        .await
        .map_err(|e| {
            ServerError::Adapter(format!(
                "AdGuard Home GET /control/filtering/status failed: {}",
                e
            ))
        })?;
    if !status_resp.status().is_success() {
        return Err(ServerError::Adapter(format!(
            "AdGuard Home /control/filtering/status returned HTTP {}",
            status_resp.status()
        )));
    }
    let status_json: Value = status_resp.json().await.map_err(|e| {
        ServerError::Adapter(format!(
            "AdGuard Home /control/filtering/status JSON error: {}",
            e
        ))
    })?;
    let existing_rules: Vec<String> = status_json
        .get("user_rules")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let merged_rules = merge_managed_user_rules(&existing_rules, &plan.managed_custom_rules);
    let rules_updated = merged_rules != existing_rules;
    if rules_updated {
        let set_url = format!("{}/control/filtering/set_rules", base);
        let resp = apply_basic_auth(
            client.post(&set_url).json(&json!({ "rules": merged_rules })),
            username,
            password,
        )
        .send()
        .await
        .map_err(|e| {
            ServerError::Adapter(format!(
                "AdGuard Home POST /control/filtering/set_rules failed: {}",
                e
            ))
        })?;
        if !resp.status().is_success() {
            return Err(ServerError::Adapter(format!(
                "AdGuard Home /control/filtering/set_rules returned HTTP {}",
                resp.status()
            )));
        }
    }

    Ok(AdGuardSyncReport {
        global_blocked_services: plan.global_blocked_services,
        clients_synced,
        managed_rules_count: plan.managed_custom_rules.len(),
        rules_updated,
    })
}

/// Optional LAN AdGuard Home synchronizer (only spawned when `adapters.adguard_home.enabled = true`).
pub async fn run_adguard_home_adapter(
    cfg: AdGuardHomeAdapterConfig,
    state: AppState,
    shutdown: CancellationToken,
) {
    let client = reqwest::Client::new();
    let user = std::env::var(&cfg.username_env).ok();
    let pass = std::env::var(&cfg.password_env).ok();
    let mut rx = state.event_bus.subscribe();
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.sync_interval_secs.max(15)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                if let Ok((policy, _)) = state.current_policy() {
                    let states = collect_profile_enforcement_snapshots(&state, &policy).await;
                    if let Err(e) = sync_adguard_home_with_states(
                        &client,
                        &cfg,
                        user.as_deref(),
                        pass.as_deref(),
                        &policy,
                        &states,
                    ).await {
                        tracing::warn!(error = %e, "Periodic AdGuard Home sync failed");
                    }
                }
            }
            recv = rx.recv() => {
                if matches!(
                    recv,
                    Ok(ServerEvent::PolicyUpdated { .. }) | Ok(ServerEvent::KidTelemetryUpdated { .. })
                ) {
                    if let Ok((policy, _)) = state.current_policy() {
                        let states = collect_profile_enforcement_snapshots(&state, &policy).await;
                        if let Err(e) = sync_adguard_home_with_states(
                            &client,
                            &cfg,
                            user.as_deref(),
                            pass.as_deref(),
                            &policy,
                            &states,
                        ).await {
                            tracing::warn!(error = %e, "Event-triggered AdGuard Home sync failed");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AdGuardClientMapping;

    #[test]
    fn adguard_sync_plan_scopes_per_kid_services_and_domains() {
        let mut policy =
            PolicyDocument::from_json_str(include_str!("../../../../config/policy.example.json"))
                .expect("example policy");
        let kid = policy.profile_mut("kid_younger").expect("kid_younger");
        kid.dns.custom_block.push("BadSite.Example.".to_string());
        kid.dns.custom_allow.push("School.Example".to_string());

        let cfg = AdGuardHomeAdapterConfig {
            enabled: true,
            client_mappings: vec![AdGuardClientMapping {
                profile_id: "kid_younger".to_string(),
                client_name: "Younger-iPad".to_string(),
                ids: vec!["192.168.1.45".to_string()],
            }],
            ..AdGuardHomeAdapterConfig::default()
        };

        let plan = compute_adguard_sync_plan(&policy, &cfg);
        assert_eq!(plan.clients.len(), 1);
        assert_eq!(plan.clients[0].client_name, "Younger-iPad");
        assert!(plan.clients[0].blocked_services.contains(&"discord".to_string()));
        assert!(plan
            .managed_custom_rules
            .contains(&"||badsite.example^$client='Younger-iPad'".to_string()));
        assert!(plan
            .managed_custom_rules
            .contains(&"@@||school.example^$client='Younger-iPad'".to_string()));
        assert_eq!(plan.managed_custom_rules.first().map(String::as_str), Some(MANAGED_RULES_BEGIN));
        assert_eq!(plan.managed_custom_rules.last().map(String::as_str), Some(MANAGED_RULES_END));
    }

    #[test]
    fn merge_managed_user_rules_preserves_custom_entries_idempotently() {
        let existing = vec![
            "||ads.example.com^".to_string(),
            MANAGED_RULES_BEGIN.to_string(),
            "||old-rule.example^".to_string(),
            MANAGED_RULES_END.to_string(),
            "@@||bank.example.com^".to_string(),
        ];
        let managed = vec![
            MANAGED_RULES_BEGIN.to_string(),
            "||new-rule.example^$client='Leo-iPad'".to_string(),
            MANAGED_RULES_END.to_string(),
        ];
        let merged = merge_managed_user_rules(&existing, &managed);
        assert_eq!(
            merged,
            vec![
                "||ads.example.com^".to_string(),
                "@@||bank.example.com^".to_string(),
                MANAGED_RULES_BEGIN.to_string(),
                "||new-rule.example^$client='Leo-iPad'".to_string(),
                MANAGED_RULES_END.to_string(),
            ]
        );
        // Second merge is idempotent.
        assert_eq!(merge_managed_user_rules(&merged, &managed), merged);
    }

    #[test]
    fn adguard_live_schedule_sync_handles_curfew_budget_exhaustion_and_homework_mode() {
        let policy =
            PolicyDocument::from_json_str(include_str!("../../../../config/policy.example.json"))
                .expect("example policy");
        let cfg = AdGuardHomeAdapterConfig {
            enabled: true,
            sync_live_schedules: true,
            client_mappings: vec![
                AdGuardClientMapping {
                    profile_id: "kid_younger".to_string(),
                    client_name: "Younger-Switch".to_string(),
                    ids: vec!["192.168.1.50".to_string()],
                },
                AdGuardClientMapping {
                    profile_id: "kid_older".to_string(),
                    client_name: "Older-Console".to_string(),
                    ids: vec!["192.168.1.51".to_string()],
                },
            ],
            ..AdGuardHomeAdapterConfig::default()
        };

        // 1. Homework Mode on kid_younger -> wildcard block + educational allowlist exceptions.
        let mut hw_states = BTreeMap::new();
        hw_states.insert(
            "kid_younger".to_string(),
            ProfileEnforcementSnapshot {
                homework_active: true,
                ..Default::default()
            },
        );
        let hw_plan = compute_adguard_sync_plan_with_states(&policy, &cfg, &hw_states);
        assert!(hw_plan
            .managed_custom_rules
            .contains(&"||*^$client='Younger-Switch'".to_string()));
        assert!(hw_plan
            .managed_custom_rules
            .contains(&"@@||wikipedia.org^$client='Younger-Switch'".to_string()));
        assert!(hw_plan.clients[0]
            .blocked_services
            .contains(&"roblox".to_string()));

        // 2. Curfew on both kids -> kid_younger paused (`||*^`), kid_older (trust_mode: true) NOT hard-paused!
        let mut curfew_states = BTreeMap::new();
        curfew_states.insert(
            "kid_younger".to_string(),
            ProfileEnforcementSnapshot {
                curfew_active: true,
                ..Default::default()
            },
        );
        curfew_states.insert(
            "kid_older".to_string(),
            ProfileEnforcementSnapshot {
                curfew_active: true,
                ..Default::default()
            },
        );
        let curfew_plan = compute_adguard_sync_plan_with_states(&policy, &cfg, &curfew_states);
        assert!(curfew_plan
            .managed_custom_rules
            .contains(&"||*^$client='Younger-Switch'".to_string()));
        assert!(!curfew_plan
            .managed_custom_rules
            .contains(&"||*^$client='Older-Console'".to_string()));
    }
}
