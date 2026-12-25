use crate::auth::{now_unix_epoch, AuthenticatedParent};
use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use crate::tunnel_server::{
    broadcast_policy_update, credit_and_sync_pool_bonus, issue_and_push_allow_installs_token,
    send_hardware_controls, send_homework_toggle, send_lock_session, send_request_snapshot,
    send_toggle_holiday_mode, send_toggle_trust_mode,
};
use guard_policy::{HardwareControlsConfig, UsbWhitelistEntry};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// Identity recorded in the multi-parent audit log for actions originating from Web UI,
/// mobile API, or optional external adapters (Discord interactive callbacks, Home Assistant MQTT).
#[derive(Clone, Debug)]
pub struct ActionActor {
    pub id: String,
    pub display_name: String,
}

impl ActionActor {
    pub fn new(id: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
        }
    }
}

impl From<&AuthenticatedParent> for ActionActor {
    fn from(parent: &AuthenticatedParent) -> Self {
        Self {
            id: parent.id.clone(),
            display_name: parent.display_name.clone(),
        }
    }
}

pub fn default_allow_mins() -> u64 {
    30
}

pub fn default_allow_reason() -> String {
    "Parent-approved software install".to_string()
}

/// Unified kid-profile action request shared across `/api/v1/kids/{profile_id}/actions`,
/// Discord interactive callbacks, and Home Assistant MQTT commands.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum KidActionRequest {
    Lock {
        #[serde(default)]
        machine_id: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
    GrantBonus {
        minutes: u32,
        #[serde(default)]
        machine_id: Option<String>,
    },
    AllowInstalls {
        machine_id: String,
        #[serde(default = "default_allow_mins")]
        duration_minutes: u64,
        #[serde(default = "default_allow_reason")]
        reason: String,
        #[serde(default)]
        allowed_sha256: Option<String>,
    },
    ToggleHomework {
        enabled: bool,
        #[serde(default)]
        machine_id: Option<String>,
    },
    ToggleTrustMode {
        enabled: bool,
        #[serde(default)]
        machine_id: Option<String>,
    },
    ToggleHoliday {
        enabled: bool,
        #[serde(default)]
        machine_id: Option<String>,
    },
    RequestSnapshot {
        #[serde(default)]
        machine_id: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
    UpdateHardwareControls {
        controls: HardwareControlsConfig,
        #[serde(default)]
        machine_id: Option<String>,
    },
}

/// Request payload for approving or denying a pending queue item (`BonusRequested`,
/// `ChoreSubmitted`, `InstallBlocked`, `UsbBlocked`, `DnsBlocked`).
#[derive(Clone, Debug, Deserialize)]
pub struct ResolveApprovalRequest {
    pub decision: String,
    #[serde(default)]
    pub minutes: Option<u32>,
    #[serde(default)]
    pub duration_minutes: Option<u64>,
    #[serde(default)]
    pub permanent_whitelist: bool,
}

/// Resolve all machine IDs associated with a kid profile (active live sessions first,
/// followed by bound accounts and online machines fallback if none are explicitly bound).
pub async fn resolve_profile_target_machines(state: &AppState, profile_id: &str) -> Vec<String> {
    let mut machines: Vec<String> = Vec::new();
    {
        let live = state.live_kid_statuses.read().await;
        for (mid, statuses) in live.iter() {
            if statuses.iter().any(|s| s.profile_id == profile_id) && !machines.contains(mid) {
                machines.push(mid.clone());
            }
        }
    }
    if let Ok((policy, _)) = state.current_policy() {
        if let Some(prof) = policy.profile(profile_id) {
            for b in &prof.bound_accounts {
                if !b.machine_id.trim().is_empty() && !machines.contains(&b.machine_id) {
                    machines.push(b.machine_id.clone());
                }
            }
        }
    }
    if let Ok(accounts) = state.store.list_discovered_accounts(None, false) {
        for a in accounts {
            if a.bound_profile_id.as_deref() == Some(profile_id)
                && !a.machine_id.trim().is_empty()
                && !machines.contains(&a.machine_id)
            {
                machines.push(a.machine_id);
            }
        }
    }
    if machines.is_empty() {
        for mid in state.agents.online_machine_ids().await {
            if !machines.contains(&mid) {
                machines.push(mid);
            }
        }
    }
    machines
}

/// Execute a unified kid-profile action, persisting policy mutations when applicable,
/// dispatching real tunnel commands to connected agents, and recording an immutable audit entry.
pub async fn execute_kid_action(
    state: &AppState,
    actor: &ActionActor,
    profile_id: &str,
    req: KidActionRequest,
) -> Result<serde_json::Value, ServerError> {
    let (mut policy, _) = state.current_policy()?;
    if policy.profile(profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    let now = now_unix_epoch();

    match req {
        KidActionRequest::Lock { machine_id, reason } => {
            let reason_str = reason.unwrap_or_else(|| "Parent remote lock".to_string());
            let delivered =
                send_lock_session(state, profile_id, &reason_str, machine_id.as_deref()).await;
            state.set_remote_lock(profile_id, true);
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_lock",
                profile_id,
                json!({ "reason": reason_str, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "lock",
                "profile_id": profile_id,
                "delivered_machines": delivered,
            }))
        }
        KidActionRequest::GrantBonus {
            minutes,
            machine_id,
        } => {
            if minutes == 0 || minutes > 480 {
                return Err(ServerError::BadRequest(
                    "minutes must be between 1 and 480".to_string(),
                ));
            }
            let delivered = credit_and_sync_pool_bonus(
                state,
                profile_id,
                minutes,
                false,
                machine_id.as_deref(),
            )
            .await;
            state.set_remote_lock(profile_id, false);
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_grant_bonus",
                profile_id,
                json!({ "minutes": minutes, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "grant_bonus",
                "profile_id": profile_id,
                "minutes": minutes,
                "delivered_machines": delivered,
            }))
        }
        KidActionRequest::AllowInstalls {
            machine_id,
            duration_minutes,
            reason,
            allowed_sha256,
        } => {
            if machine_id.trim().is_empty() {
                return Err(ServerError::BadRequest(
                    "machine_id cannot be empty".to_string(),
                ));
            }
            let (token, delivered) = issue_and_push_allow_installs_token(
                state,
                profile_id,
                machine_id.trim(),
                &actor.id,
                duration_minutes,
                &reason,
                allowed_sha256,
            )
            .await?;
            let expires_at = now.saturating_add(duration_minutes.clamp(1, 1440) * 60);
            state.set_install_mode_until(profile_id, expires_at);
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_allow_installs",
                &format!("{}:{}", machine_id.trim(), profile_id),
                json!({ "duration_minutes": duration_minutes, "reason": reason, "delivered": delivered }),
            )?;
            Ok(json!({
                "action": "allow_installs",
                "profile_id": profile_id,
                "token": token,
                "delivered": delivered,
            }))
        }
        KidActionRequest::ToggleHomework {
            enabled,
            machine_id,
        } => {
            if let Some(p) = policy.profile_mut(profile_id) {
                p.homework_mode.enabled_manual = enabled;
            }
            let new_rev = format!("rev-{}", Uuid::new_v4().simple());
            state.store.save_policy(&policy, &new_rev, now)?;
            let delivered =
                send_homework_toggle(state, profile_id, enabled, machine_id.as_deref()).await;
            state.event_bus.publish(ServerEvent::PolicyUpdated {
                revision_id: new_rev.clone(),
                updated_by: actor.display_name.clone(),
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_toggle_homework",
                profile_id,
                json!({ "enabled": enabled, "revision_id": new_rev, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "toggle_homework",
                "profile_id": profile_id,
                "enabled": enabled,
                "revision_id": new_rev,
                "delivered_machines": delivered,
            }))
        }
        KidActionRequest::ToggleTrustMode {
            enabled,
            machine_id,
        } => {
            if let Some(p) = policy.profile_mut(profile_id) {
                p.trust_mode = enabled;
            }
            let new_rev = format!("rev-{}", Uuid::new_v4().simple());
            state.store.save_policy(&policy, &new_rev, now)?;
            let delivered =
                send_toggle_trust_mode(state, profile_id, enabled, machine_id.as_deref()).await;
            state.event_bus.publish(ServerEvent::PolicyUpdated {
                revision_id: new_rev.clone(),
                updated_by: actor.display_name.clone(),
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_toggle_trust_mode",
                profile_id,
                json!({ "enabled": enabled, "revision_id": new_rev, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "toggle_trust_mode",
                "profile_id": profile_id,
                "enabled": enabled,
                "revision_id": new_rev,
                "delivered_machines": delivered,
            }))
        }
        KidActionRequest::ToggleHoliday {
            enabled,
            machine_id,
        } => {
            if let Some(p) = policy.profile_mut(profile_id) {
                p.holiday_override_active = enabled;
            }
            let new_rev = format!("rev-{}", Uuid::new_v4().simple());
            state.store.save_policy(&policy, &new_rev, now)?;
            let delivered =
                send_toggle_holiday_mode(state, profile_id, enabled, machine_id.as_deref()).await;
            state.event_bus.publish(ServerEvent::PolicyUpdated {
                revision_id: new_rev.clone(),
                updated_by: actor.display_name.clone(),
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_toggle_holiday",
                profile_id,
                json!({ "enabled": enabled, "revision_id": new_rev, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "toggle_holiday",
                "profile_id": profile_id,
                "enabled": enabled,
                "revision_id": new_rev,
                "delivered_machines": delivered,
            }))
        }
        KidActionRequest::RequestSnapshot { machine_id, reason } => {
            let reason_str = reason.unwrap_or_else(|| "Parent requested snapshot".to_string());
            let delivered =
                send_request_snapshot(state, profile_id, &reason_str, machine_id.as_deref()).await;
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_request_snapshot",
                profile_id,
                json!({ "reason": reason_str, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "request_snapshot",
                "profile_id": profile_id,
                "delivered_machines": delivered,
            }))
        }
        KidActionRequest::UpdateHardwareControls {
            controls,
            machine_id,
        } => {
            if let Some(p) = policy.profile_mut(profile_id) {
                p.hardware_controls = controls.clone();
            }
            let new_rev = format!("rev-{}", Uuid::new_v4().simple());
            state.store.save_policy(&policy, &new_rev, now)?;
            let delivered = send_hardware_controls(
                state,
                profile_id,
                controls.clone(),
                machine_id.as_deref(),
            )
            .await;
            state.event_bus.publish(ServerEvent::PolicyUpdated {
                revision_id: new_rev.clone(),
                updated_by: actor.display_name.clone(),
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "kid_action_update_hardware_controls",
                profile_id,
                json!({ "controls": controls, "revision_id": new_rev, "delivered_machines": delivered }),
            )?;
            Ok(json!({
                "action": "update_hardware_controls",
                "profile_id": profile_id,
                "revision_id": new_rev,
                "delivered_machines": delivered,
            }))
        }
    }
}

/// Clear the tracked remote lock flag for a kid profile (e.g. when toggled OFF from Home Assistant).
pub fn clear_remote_lock(
    state: &AppState,
    actor: &ActionActor,
    profile_id: &str,
) -> Result<serde_json::Value, ServerError> {
    let (policy, _) = state.current_policy()?;
    if policy.profile(profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    state.set_remote_lock(profile_id, false);
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "kid_action_clear_remote_lock",
        profile_id,
        json!({ "locked": false }),
    )?;
    Ok(json!({
        "action": "clear_remote_lock",
        "profile_id": profile_id,
        "locked": false,
    }))
}

/// Clear an active temporary install-mode window for a kid profile (e.g. toggled OFF from Home Assistant).
pub fn disable_install_mode(
    state: &AppState,
    actor: &ActionActor,
    profile_id: &str,
) -> Result<serde_json::Value, ServerError> {
    let (policy, _) = state.current_policy()?;
    if policy.profile(profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    state.clear_install_mode(profile_id);
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "kid_action_disable_install_mode",
        profile_id,
        json!({ "install_mode": false }),
    )?;
    Ok(json!({
        "action": "disable_install_mode",
        "profile_id": profile_id,
        "install_mode": false,
    }))
}

/// Resolve a pending approval queue item (`BonusRequested`, `ChoreSubmitted`, `InstallBlocked`,
/// `UsbBlocked`, or `DnsBlocked`) from Web UI, mobile API, or Discord interactive callbacks.
pub async fn resolve_approval_item(
    state: &AppState,
    actor: &ActionActor,
    id: i64,
    req: ResolveApprovalRequest,
) -> Result<serde_json::Value, ServerError> {
    let decision = req.decision.trim().to_ascii_lowercase();
    if decision != "approve" && decision != "deny" {
        return Err(ServerError::BadRequest(
            "decision must be 'approve' or 'deny'".to_string(),
        ));
    }

    let Some(ev) = state.store.get_alert_event(id)? else {
        return Err(ServerError::NotFound(format!(
            "Approval item #{} not found",
            id
        )));
    };
    if ev.acknowledged {
        return Err(ServerError::Conflict(format!(
            "Approval item #{} was already resolved",
            id
        )));
    }

    let now = now_unix_epoch();

    if decision == "deny" {
        let ack_label = format!("denied by {}", actor.display_name);
        state.store.acknowledge_alert(id, &ack_label)?;
        state.record_audit(
            &actor.id,
            &actor.display_name,
            "deny_approval_request",
            &format!("{}:{}", ev.event_kind, id),
            json!({
                "machine_id": ev.machine_id,
                "profile_id": ev.profile_id,
                "event_kind": ev.event_kind,
            }),
        )?;
        state.event_bus.publish(ServerEvent::ApprovalResolved {
            id,
            decision: "deny".to_string(),
            actor_name: actor.display_name.clone(),
        });
        return Ok(json!({
            "resolved": true,
            "id": id,
            "decision": "deny",
            "event_kind": ev.event_kind,
        }));
    }

    let (mut policy, _) = state.current_policy()?;
    let profile_id = ev
        .profile_id
        .clone()
        .or_else(|| {
            ev.payload_json
                .get("profile_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .or_else(|| policy.profiles.first().map(|p| p.profile_id.clone()))
        .ok_or_else(|| {
            ServerError::BadRequest("No kid profile associated with approval item".to_string())
        })?;
    if policy.profile(&profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }

    let result_detail: serde_json::Value;

    match ev.event_kind.as_str() {
        "BonusRequested" => {
            let mins = req
                .minutes
                .or_else(|| {
                    ev.payload_json
                        .get("requested_minutes")
                        .or_else(|| ev.payload_json.get("minutes"))
                        .and_then(|v| v.as_u64())
                        .map(|m| m as u32)
                })
                .unwrap_or(30)
                .clamp(1, 480);
            let delivered = credit_and_sync_pool_bonus(
                state,
                &profile_id,
                mins,
                false,
                Some(&ev.machine_id),
            )
            .await;
            result_detail = json!({
                "action": "grant_bonus",
                "profile_id": profile_id,
                "minutes": mins,
                "delivered_machines": delivered,
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "approve_bonus_request",
                &profile_id,
                result_detail.clone(),
            )?;
        }
        "ChoreSubmitted" => {
            let chore_id = ev
                .payload_json
                .get("chore_id")
                .and_then(|v| v.as_str())
                .unwrap_or("chore");
            let reward_mins = req
                .minutes
                .or_else(|| {
                    policy
                        .profile(&profile_id)
                        .and_then(|p| p.chores.iter().find(|c| c.id == chore_id))
                        .map(|c| c.reward_minutes)
                })
                .or_else(|| {
                    ev.payload_json
                        .get("reward_minutes")
                        .and_then(|v| v.as_u64())
                        .map(|m| m as u32)
                })
                .unwrap_or(20)
                .clamp(1, 480);
            let delivered = credit_and_sync_pool_bonus(
                state,
                &profile_id,
                reward_mins,
                true,
                Some(&ev.machine_id),
            )
            .await;
            result_detail = json!({
                "action": "approve_chore",
                "profile_id": profile_id,
                "chore_id": chore_id,
                "reward_minutes": reward_mins,
                "delivered_machines": delivered,
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "approve_chore_claim",
                &format!("{}:{}", profile_id, chore_id),
                result_detail.clone(),
            )?;
        }
        "InstallBlocked" => {
            let exe_path = ev
                .payload_json
                .get("exe_path")
                .or_else(|| ev.payload_json.get("file_path"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let sha256 = ev
                .payload_json
                .get("sha256")
                .or_else(|| ev.payload_json.get("file_sha256"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            let duration = req.duration_minutes.unwrap_or(30).clamp(1, 1440);
            let reason = format!(
                "Approved blocked executable {}",
                exe_path.as_deref().unwrap_or("(unknown)")
            );

            let mut pushed_policy_machines = Vec::new();
            let mut revision_id = None;
            if req.permanent_whitelist {
                if let Some(prof) = policy.profile_mut(&profile_id) {
                    if let Some(ref h) = sha256 {
                        if !prof
                            .install_whitelist
                            .sha256_hashes
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(h))
                        {
                            prof.install_whitelist.sha256_hashes.push(h.clone());
                        }
                    } else if let Some(ref p) = exe_path {
                        if !prof
                            .install_whitelist
                            .path_globs
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(p))
                        {
                            prof.install_whitelist.path_globs.push(p.clone());
                        }
                    }
                }
                policy.validate()?;
                let rev = format!("rev-{}", Uuid::new_v4().simple());
                state.store.save_policy(&policy, &rev, now)?;
                let dns_cfg = state.current_dns_config().ok();
                pushed_policy_machines =
                    broadcast_policy_update(state, &rev, policy, dns_cfg).await;
                state.event_bus.publish(ServerEvent::PolicyUpdated {
                    revision_id: rev.clone(),
                    updated_by: actor.display_name.clone(),
                });
                revision_id = Some(rev);
            }

            let (token, token_delivered) = issue_and_push_allow_installs_token(
                state,
                &profile_id,
                &ev.machine_id,
                &actor.id,
                duration,
                &reason,
                sha256.clone(),
            )
            .await?;
            let approval_scope = if sha256.is_some() {
                "single_sha256"
            } else {
                // Only open a broad timed install window when no SHA-256 hash was captured.
                state.set_install_mode_until(&profile_id, now.saturating_add(duration * 60));
                "timed_window"
            };
            result_detail = json!({
                "action": "approve_executable",
                "approval_scope": approval_scope,
                "profile_id": profile_id,
                "exe_path": exe_path,
                "sha256": sha256,
                "permanent_whitelist": req.permanent_whitelist,
                "revision_id": revision_id,
                "pushed_policy_machines": pushed_policy_machines,
                "token_delivered": token_delivered,
                "token_id": token.claims_json,
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "approve_blocked_executable",
                &format!("{}:{}", ev.machine_id, profile_id),
                result_detail.clone(),
            )?;
        }
        "UsbBlocked" => {
            let serial = ev
                .payload_json
                .get("serial_number")
                .or_else(|| ev.payload_json.get("serial"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let hw_id = ev
                .payload_json
                .get("hardware_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("USBSTOR\\DISK")
                .to_string();
            let label = ev
                .payload_json
                .get("label")
                .or_else(|| ev.payload_json.get("device_name"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Approved USB Drive")
                .to_string();

            if let Some(prof) = policy.profile_mut(&profile_id) {
                let already = prof.usb_whitelist.iter().any(|u| {
                    u.hardware_id.eq_ignore_ascii_case(&hw_id) && u.serial_number == serial
                });
                if !already {
                    prof.usb_whitelist.push(UsbWhitelistEntry {
                        label: label.clone(),
                        hardware_id: hw_id.clone(),
                        serial_number: serial.clone(),
                    });
                }
            }
            policy.validate()?;
            let rev = format!("rev-{}", Uuid::new_v4().simple());
            state.store.save_policy(&policy, &rev, now)?;
            let dns_cfg = state.current_dns_config().ok();
            let pushed = broadcast_policy_update(state, &rev, policy, dns_cfg).await;
            state.event_bus.publish(ServerEvent::PolicyUpdated {
                revision_id: rev.clone(),
                updated_by: actor.display_name.clone(),
            });
            result_detail = json!({
                "action": "whitelist_usb",
                "profile_id": profile_id,
                "label": label,
                "hardware_id": hw_id,
                "serial_number": serial,
                "revision_id": rev,
                "pushed_machines": pushed,
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "approve_blocked_usb",
                &format!("{}:{}", profile_id, serial.as_deref().unwrap_or(&hw_id)),
                result_detail.clone(),
            )?;
        }
        "DnsBlocked" => {
            let domain = ev
                .payload_json
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServerError::BadRequest(
                        "DnsBlocked event payload is missing a valid domain".to_string(),
                    )
                })?;

            if let Some(prof) = policy.profile_mut(&profile_id) {
                prof.dns
                    .custom_block
                    .retain(|d| !d.trim().trim_end_matches('.').eq_ignore_ascii_case(&domain));
                if !prof
                    .dns
                    .custom_allow
                    .iter()
                    .any(|d| d.trim().trim_end_matches('.').eq_ignore_ascii_case(&domain))
                {
                    prof.dns.custom_allow.push(domain.clone());
                }
            }
            policy.validate()?;
            let rev = format!("rev-{}", Uuid::new_v4().simple());
            state.store.save_policy(&policy, &rev, now)?;
            let dns_cfg = state.current_dns_config().ok();
            let pushed = broadcast_policy_update(state, &rev, policy, dns_cfg).await;
            state.event_bus.publish(ServerEvent::PolicyUpdated {
                revision_id: rev.clone(),
                updated_by: actor.display_name.clone(),
            });
            result_detail = json!({
                "action": "allow_domain",
                "profile_id": profile_id,
                "domain": domain,
                "revision_id": rev,
                "pushed_machines": pushed,
            });
            state.record_audit(
                &actor.id,
                &actor.display_name,
                "approve_blocked_domain",
                &format!("{}:{}", profile_id, domain),
                result_detail.clone(),
            )?;
        }
        other => {
            return Err(ServerError::BadRequest(format!(
                "Event kind '{}' is not an approval queue item",
                other
            )));
        }
    }

    let ack_label = format!("approved by {}", actor.display_name);
    state.store.acknowledge_alert(id, &ack_label)?;
    state.event_bus.publish(ServerEvent::ApprovalResolved {
        id,
        decision: "approve".to_string(),
        actor_name: actor.display_name.clone(),
    });

    Ok(json!({
        "resolved": true,
        "id": id,
        "decision": "approve",
        "event_kind": ev.event_kind,
        "detail": result_detail,
    }))
}
