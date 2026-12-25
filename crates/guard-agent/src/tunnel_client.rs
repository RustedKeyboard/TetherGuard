use crate::config::AgentConfig;
use crate::enforcer::EnforcementEngine;
use crate::error::AgentError;
use crate::platform::current_local_datetime;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
pub use guard_policy::{GuardAgentEvent, GuardServerCommand};
use guard_policy::{LocalDateTime, ReportedAccount};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tether_core::tunnel::{connect_mtls, ReconnectBackoff, TunnelClientConfig};
use tether_core::{
    build_tls_client_config_for_stamped, extract_and_verify_config, set_private_dir_permissions,
    strip_existing_trailer, verify_profile_input, StampedClientConfig, WireFrame,
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// Dispatch a single `GuardServerCommand` against `EnforcementEngine`, returning zero or more
/// `GuardAgentEvent` replies to transmit back over the mTLS tunnel.
pub fn dispatch_server_command(
    engine: &mut EnforcementEngine,
    cmd: GuardServerCommand,
    now_dt: LocalDateTime,
    now_epoch: u64,
) -> Result<Vec<GuardAgentEvent>, AgentError> {
    match cmd {
        GuardServerCommand::PolicyPush {
            revision_id,
            policy,
            dns_config,
        } => {
            engine.stage_policy_update(&revision_id, policy, dns_config, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "policy_push".to_string(),
                ok: true,
                detail: format!("Staged revision '{}' (dead-man's switch armed)", revision_id),
            }])
        }
        GuardServerCommand::RulesPush { rules_toml } => {
            engine.update_rules(&rules_toml, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "rules_push".to_string(),
                ok: true,
                detail: "Alert rules reloaded".to_string(),
            }])
        }
        GuardServerCommand::DnsConfigPush {
            revision_id,
            dns_config,
        } => {
            let current_policy = engine.policy().clone();
            engine.stage_policy_update(&revision_id, current_policy, Some(dns_config), now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "dns_config_push".to_string(),
                ok: true,
                detail: format!("Staged DNS revision '{}'", revision_id),
            }])
        }
        GuardServerCommand::AckPolicyRevision { revision_id } => {
            let disarmed = engine.ack_policy_update(&revision_id, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "ack_policy_revision".to_string(),
                ok: disarmed,
                detail: if disarmed {
                    format!("Disarmed dead-man's switch for '{}'", revision_id)
                } else {
                    format!("No pending rollback snapshot matched '{}'", revision_id)
                },
            }])
        }
        GuardServerCommand::PushAllowInstallsToken { token } => {
            let token_id = engine.install_allow_token(token, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "push_allow_installs_token".to_string(),
                ok: true,
                detail: format!("Cached signed AllowInstallsToken '{}'", token_id),
            }])
        }
        GuardServerCommand::GrantBonusMinutes {
            profile_id,
            minutes,
        } => {
            let ok = engine.grant_parent_bonus_minutes(&profile_id, minutes, now_dt.date)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "grant_bonus_minutes".to_string(),
                ok,
                detail: if ok {
                    format!("Granted +{} min to '{}'", minutes, profile_id)
                } else {
                    format!("Unknown profile '{}'", profile_id)
                },
            }])
        }
        GuardServerCommand::ToggleHomeworkMode {
            profile_id,
            enabled,
        } => {
            let ok = engine.set_homework_mode(&profile_id, enabled, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "toggle_homework_mode".to_string(),
                ok,
                detail: format!("Homework Mode for '{}' -> {}", profile_id, enabled),
            }])
        }
        GuardServerCommand::LockSession { profile_id, reason } => {
            let locked = engine.lock_profile_sessions(&profile_id, &reason, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "lock_session".to_string(),
                ok: true,
                detail: format!("Locked {} active session(s) for '{}'", locked, profile_id),
            }])
        }
        GuardServerCommand::ToggleTrustMode {
            profile_id,
            enabled,
        } => {
            let ok = engine.set_trust_mode(&profile_id, enabled, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "toggle_trust_mode".to_string(),
                ok,
                detail: format!("Trust Mode for '{}' -> {}", profile_id, enabled),
            }])
        }
        GuardServerCommand::ToggleHolidayMode {
            profile_id,
            enabled,
        } => {
            let ok = engine.set_holiday_override(&profile_id, enabled, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "toggle_holiday_mode".to_string(),
                ok,
                detail: format!("Holiday Mode for '{}' -> {}", profile_id, enabled),
            }])
        }
        GuardServerCommand::RequestSnapshot { profile_id, reason } => {
            let queued = engine.request_profile_snapshot(&profile_id, &reason, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "request_snapshot".to_string(),
                ok: true,
                detail: format!(
                    "Queued snapshot request for {} active session(s) of '{}'",
                    queued, profile_id
                ),
            }])
        }
        GuardServerCommand::UpdateHardwareControls {
            profile_id,
            controls,
        } => {
            let ok = engine.update_hardware_controls(&profile_id, controls, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "update_hardware_controls".to_string(),
                ok,
                detail: format!("Updated hardware controls for '{}'", profile_id),
            }])
        }
        GuardServerCommand::SetOfflineTotpSecret { secret_base32 } => {
            engine.set_offline_totp_secret(&secret_base32, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "set_offline_totp_secret".to_string(),
                ok: true,
                detail: "Updated offline TOTP secret".to_string(),
            }])
        }
        GuardServerCommand::SetParentSigningPubkey { pubkey_hex } => {
            let bytes = hex::decode(pubkey_hex.trim())
                .map_err(|e| AgentError::Config(format!("invalid pubkey_hex: {}", e)))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| AgentError::Config("pubkey_hex must decode to 32 bytes".to_string()))?;
            let pinned = engine.pin_parent_signing_pubkey_if_unset(arr, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "set_parent_signing_pubkey".to_string(),
                ok: true,
                detail: if pinned {
                    "Pinned parent Ed25519 signing public key (TOFU over mTLS)".to_string()
                } else {
                    "Retained previously pinned Ed25519 signing public key".to_string()
                },
            }])
        }
        GuardServerCommand::ServerTimeSync { server_utc_epoch } => {
            let drifted = engine.handle_server_time_sync(server_utc_epoch, now_epoch)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "server_time_sync".to_string(),
                ok: !drifted,
                detail: if drifted {
                    "Clock drift tamper alert queued".to_string()
                } else {
                    "Clock within tolerance".to_string()
                },
            }])
        }
        GuardServerCommand::AckOutbox { up_to_id } => {
            let deleted = engine.store().ack_outbox_through(up_to_id)?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "ack_outbox".to_string(),
                ok: true,
                detail: format!("Acknowledged {} outbox events through id {}", deleted, up_to_id),
            }])
        }
        GuardServerCommand::AgentUpdateAvailable {
            update,
            payload_base64,
        } => {
            let Some(b64) = payload_base64.as_deref().map(str::trim).filter(|s| !s.is_empty())
            else {
                // Verify manifest signature even when binary will be fetched out-of-band.
                let detail = match engine.config().parent_signing_pubkey()? {
                    Some(pk) => match update.verify(&pk) {
                        Ok(m) => format!("Verified signed update manifest v{}", m.version),
                        Err(e) => {
                            return Ok(vec![GuardAgentEvent::CommandAck {
                                command: "agent_update_available".to_string(),
                                ok: false,
                                detail: format!("Rejected unsigned/forged update: {}", e),
                            }])
                        }
                    },
                    None => "Update manifest received (awaiting pinned signing pubkey)".to_string(),
                };
                return Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_available".to_string(),
                    ok: true,
                    detail,
                }]);
            };

            let payload = BASE64
                .decode(b64)
                .map_err(|e| AgentError::Config(format!("invalid update base64: {}", e)))?;
            let staged_target = engine.config().data_dir.join("staged-guard-agent.bin");
            match engine.verify_and_apply_update(&update, &payload, &staged_target) {
                Ok(res) => Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_available".to_string(),
                    ok: true,
                    detail: format!(
                        "Verified Ed25519 signature & SHA-256 and staged update v{} at {}",
                        res.manifest.version,
                        res.target_path.display()
                    ),
                }]),
                Err(e) => Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_available".to_string(),
                    ok: false,
                    detail: format!("Rejected agent update: {}", e),
                }]),
            }
        }
    }
}

/// Verify a server-stamped executable's `TTHCFG01` trailer and return both the parsed
/// `StampedClientConfig` and the exact raw verified trailer suffix bytes (which can be stored
/// inside ACL-protected `C:\ProgramData\TetherGuard\enrolled.tethercfg` while stripping the
/// trailer from the `Users`-executable binary under `C:\Program Files\TetherGuard`).
pub fn extract_raw_stamped_trailer(
    exe_bytes: &[u8],
) -> Result<(StampedClientConfig, Vec<u8>), AgentError> {
    let stamped = extract_and_verify_config(exe_bytes).map_err(AgentError::Tunnel)?;
    let stripped = strip_existing_trailer(exe_bytes);
    if stripped.len() >= exe_bytes.len() {
        return Err(AgentError::Tunnel(
            "Verified stamped config missing trailer suffix".to_string(),
        ));
    }
    Ok((stamped, exe_bytes[stripped.len()..].to_vec()))
}

/// If `exe_path` contains a valid Ed25519-signed `TTHCFG01` trailer, persist those verified
/// trailer bytes into `config.enrolled_profile_path()` (with restricted directory permissions)
/// so the installed `Program Files` binary can be stripped of all embedded mTLS secrets.
pub fn persist_stamped_trailer_to_data_dir(
    exe_path: &std::path::Path,
    config: &AgentConfig,
) -> Result<Option<StampedClientConfig>, AgentError> {
    let exe_bytes = std::fs::read(exe_path)?;
    let Ok((stamped, raw_trailer)) = extract_raw_stamped_trailer(&exe_bytes) else {
        return Ok(None);
    };
    std::fs::create_dir_all(&config.data_dir)?;
    let _ = set_private_dir_permissions(&config.data_dir);
    let dest = config.enrolled_profile_path();
    let tmp = dest.with_extension("tethercfg.tmp");
    std::fs::write(&tmp, &raw_trailer)?;
    let _ = std::fs::remove_file(&dest);
    std::fs::rename(&tmp, &dest)?;
    Ok(Some(stamped))
}

fn load_stamped_from_profile_file(path: &std::path::Path) -> Result<StampedClientConfig, AgentError> {
    let raw_bytes = std::fs::read(path)?;
    if let Ok(cfg) = extract_and_verify_config(&raw_bytes) {
        return Ok(cfg);
    }
    let text = String::from_utf8(raw_bytes)
        .map_err(|_| AgentError::Tunnel("Profile file is neither a valid TTHCFG01 trailer nor UTF-8 .tethercfg".to_string()))?;
    verify_profile_input(&text).map_err(AgentError::Tunnel)
}

/// Attempt to load an mTLS `TunnelClientConfig` in priority order:
/// 1. Explicit `config.tunnel.profile_path` (`.tethercfg` or raw `TTHCFG01` trailer)
/// 2. Persisted `config.enrolled_profile_path()` (`C:\ProgramData\TetherGuard\enrolled.tethercfg`)
/// 3. Signed `TTHCFG01` trailer embedded directly in the running `guard-agent.exe`
///
/// Returns `Ok(None)` when operating in standalone/offline mode without a configured server profile.
pub fn load_tunnel_client_config(
    config: &AgentConfig,
) -> Result<Option<TunnelClientConfig>, AgentError> {
    let stamped = if let Some(ref profile_path) = config.tunnel.profile_path {
        load_stamped_from_profile_file(profile_path)?
    } else if config.enrolled_profile_path().exists() {
        load_stamped_from_profile_file(&config.enrolled_profile_path())?
    } else {
        match std::env::current_exe()
            .ok()
            .and_then(|exe| std::fs::read(exe).ok())
            .and_then(|bytes| extract_and_verify_config(&bytes).ok())
        {
            Some(cfg) => cfg,
            None => return Ok(None),
        }
    };

    let tls_cfg = build_tls_client_config_for_stamped(&stamped).map_err(AgentError::Tunnel)?;
    Ok(Some(TunnelClientConfig::new(
        stamped.server_addr,
        stamped.fallback_server_addr,
        stamped.server_sni,
        tls_cfg,
    )))
}

/// Persistent outbound mTLS 1.3 reverse-tunnel loop with exponential backoff, offline outbox drain,
/// and live `GuardServerCommand` dispatch.
pub async fn run_tunnel_loop(
    tunnel_cfg: TunnelClientConfig,
    engine: Arc<Mutex<EnforcementEngine>>,
    heartbeat_interval: Duration,
    shutdown: CancellationToken,
) {
    let mut backoff = ReconnectBackoff::new(2, 60, Duration::from_secs(30));

    while !shutdown.is_cancelled() {
        let Some(endpoint) = backoff.current_endpoint(&tunnel_cfg.endpoints) else {
            break;
        };
        let endpoint = endpoint.to_string();
        let started = Instant::now();

        match connect_mtls(
            &endpoint,
            &tunnel_cfg.server_sni,
            Arc::clone(&tunnel_cfg.tls_config),
            tunnel_cfg.connect_timeout,
            tunnel_cfg.handshake_timeout,
        )
        .await
        {
            Ok(mut framed) => {
                tracing::info!(endpoint = %endpoint, "Connected to guard-server via mTLS 1.3");
                if let Err(e) =
                    drive_tunnel_session(&mut framed, &engine, heartbeat_interval, &shutdown).await
                {
                    tracing::warn!(endpoint = %endpoint, error = %e, "mTLS tunnel session ended");
                }
            }
            Err(e) => {
                tracing::warn!(endpoint = %endpoint, error = %e, "mTLS tunnel connect failed");
            }
        }

        if shutdown.is_cancelled() {
            break;
        }

        let wait = backoff.on_disconnect(started.elapsed(), tunnel_cfg.endpoints.len());
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

async fn drive_tunnel_session<S>(
    framed: &mut tether_core::FramedTunnel<S>,
    engine: &Arc<Mutex<EnforcementEngine>>,
    heartbeat_interval: Duration,
    shutdown: &CancellationToken,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Send initial Hello frame followed immediately by AccountInventory.
    let (hello, mut last_inventory) = {
        let guard = engine.lock().await;
        let hello = GuardAgentEvent::Hello {
            machine_id: guard.config().machine_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            active_revision_id: guard.store().load_active_revision_id().ok().flatten(),
        };
        let inv: Vec<ReportedAccount> = guard.collect_account_inventory().unwrap_or_default();
        (hello, inv)
    };
    framed.send_frame(&WireFrame::control(&hello)?).await?;
    if !last_inventory.is_empty() {
        let machine_id = engine.lock().await.config().machine_id.clone();
        let inv_ev = GuardAgentEvent::AccountInventory {
            machine_id,
            os_family: guard_policy::OsFamily::current(),
            arch: std::env::consts::ARCH.to_string(),
            accounts: last_inventory.clone(),
        };
        framed.send_frame(&WireFrame::control(&inv_ev)?).await?;
    }

    let mut ticker = tokio::time::interval(heartbeat_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = ticker.tick() => {
                let (hb, pending, maybe_inv) = {
                    let mut guard = engine.lock().await;
                    let machine_id = guard.config().machine_id.clone();
                    let now_epoch = now_unix_epoch();
                    let now_dt = current_local_datetime();
                    let kid_statuses = guard
                        .collect_kid_live_statuses(now_dt, now_epoch)
                        .unwrap_or_default();
                    let hb = GuardAgentEvent::Heartbeat {
                        machine_id: machine_id.clone(),
                        local_utc_epoch: now_epoch,
                        os_family: guard_policy::OsFamily::current(),
                        arch: std::env::consts::ARCH.to_string(),
                        active_revision_id: guard.store().load_active_revision_id().ok().flatten(),
                        kid_statuses,
                    };
                    let pending = guard.store().peek_outbox(50).unwrap_or_default();
                    let current_inv = guard.collect_account_inventory().unwrap_or_default();
                    let inv_ev = if current_inv != last_inventory && !current_inv.is_empty() {
                        last_inventory = current_inv.clone();
                        Some(GuardAgentEvent::AccountInventory {
                            machine_id,
                            os_family: guard_policy::OsFamily::current(),
                            arch: std::env::consts::ARCH.to_string(),
                            accounts: current_inv,
                        })
                    } else {
                        None
                    };
                    (hb, pending, inv_ev)
                };
                framed.send_frame(&WireFrame::control(&hb)?).await?;
                if let Some(inv_ev) = maybe_inv {
                    framed.send_frame(&WireFrame::control(&inv_ev)?).await?;
                }
                if !pending.is_empty() {
                    let batch = GuardAgentEvent::OutboxBatch { events: pending };
                    framed.send_frame(&WireFrame::control(&batch)?).await?;
                }
            }
            incoming = framed.recv_frame() => {
                match incoming? {
                    None => return Ok(()),
                    Some(frame) => {
                        let cmd: GuardServerCommand = frame.parse_control()?;
                        let now_epoch = now_unix_epoch();
                        let now_dt = current_local_datetime();
                        let replies = {
                            let mut guard = engine.lock().await;
                            dispatch_server_command(&mut guard, cmd, now_dt, now_epoch)
                                .map_err(|e| e.to_string())?
                        };
                        for reply in replies {
                            framed.send_frame(&WireFrame::control(&reply)?).await?;
                        }
                    }
                }
            }
        }
    }
}

fn now_unix_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
