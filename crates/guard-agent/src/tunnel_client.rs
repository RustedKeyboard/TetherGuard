use crate::config::AgentConfig;
use crate::enforcer::EnforcementEngine;
use crate::error::AgentError;
use crate::lockdown::{LockdownRequestContext, LockdownRunner, NativeLockdownRunner};
use crate::platform::current_local_datetime;
use crate::storage::AgentStore;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
pub use guard_policy::{GuardAgentEvent, GuardServerCommand};
use guard_policy::{LocalDateTime, LockdownStatusReport, OsFamily, ReportedAccount};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tether_core::tunnel::{connect_mtls_stream, FramedTunnel, ReconnectBackoff, TunnelClientConfig};
use tether_core::{
    build_tls_client_config_for_stamped, extract_and_verify_config, set_private_dir_permissions,
    strip_existing_trailer, verify_profile_input, write_private_file_atomic,
    StampedClientConfig, WireFrame,
};
use tokio::io::{AsyncRead, AsyncWrite};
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
                // Verify manifest signature and arm chunked transfer when no inline payload is attached.
                if engine.config().parent_signing_pubkey()?.is_none()
                    && engine.store().load_parent_signing_pubkey_hex()?.is_none()
                {
                    return Ok(vec![GuardAgentEvent::CommandAck {
                        command: "agent_update_available".to_string(),
                        ok: true,
                        detail: "Update manifest received (awaiting pinned signing pubkey)"
                            .to_string(),
                    }]);
                }
                return match engine.begin_chunked_update(update) {
                    Ok(m) => Ok(vec![GuardAgentEvent::CommandAck {
                        command: "agent_update_available".to_string(),
                        ok: true,
                        detail: format!(
                            "Verified signed update manifest v{} ({} bytes); ready for chunks",
                            m.version, m.size_bytes
                        ),
                    }]),
                    Err(e) => Ok(vec![GuardAgentEvent::CommandAck {
                        command: "agent_update_available".to_string(),
                        ok: false,
                        detail: format!("Rejected unsigned/forged update: {}", e),
                    }]),
                };
            };

            let payload = BASE64
                .decode(b64)
                .map_err(|e| AgentError::Config(format!("invalid update base64: {}", e)))?;
            match engine.apply_inline_update(&update, &payload) {
                Ok(res) => Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_available".to_string(),
                    ok: true,
                    detail: format!(
                        "Verified Ed25519 signature & SHA-256, replaced {}, restarting for v{}",
                        res.target_path.display(),
                        res.manifest.version
                    ),
                }]),
                Err(e) => Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_available".to_string(),
                    ok: false,
                    detail: format!("Rejected agent update: {}", e),
                }]),
            }
        }
        GuardServerCommand::AgentUpdateChunk {
            version,
            offset,
            data_base64,
            eof,
        } => {
            let chunk = BASE64
                .decode(data_base64.trim())
                .map_err(|e| AgentError::Config(format!("invalid update chunk base64: {}", e)))?;
            match engine.append_update_chunk(&version, offset, &chunk, eof) {
                Ok(Some(res)) => Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_chunk".to_string(),
                    ok: true,
                    detail: format!(
                        "Verified & applied chunked update v{} to {}; restarting",
                        res.manifest.version,
                        res.target_path.display()
                    ),
                }]),
                Ok(None) => Ok(Vec::new()),
                Err(e) => Ok(vec![GuardAgentEvent::CommandAck {
                    command: "agent_update_chunk".to_string(),
                    ok: false,
                    detail: format!("Rejected update chunk: {}", e),
                }]),
            }
        }
        GuardServerCommand::EnrollIdentity {
            client_key_id,
            device_name,
            ..
        } => Ok(vec![GuardAgentEvent::CommandAck {
            command: "enroll_identity".to_string(),
            ok: true,
            detail: format!(
                "Received enrolled identity '{}' ({}) — handled by tunnel session",
                device_name, client_key_id
            ),
        }]),
        GuardServerCommand::Revoked { reason } => Ok(vec![GuardAgentEvent::CommandAck {
            command: "revoked".to_string(),
            ok: false,
            detail: reason,
        }]),
        GuardServerCommand::RunLockdown {
            request_id, action, ..
        } => Ok(vec![GuardAgentEvent::CommandAck {
            command: "run_lockdown".to_string(),
            ok: true,
            detail: format!("Queued lockdown {} ({})", action.as_str(), request_id),
        }]),
        GuardServerCommand::RemoteSession { .. } => Ok(vec![]),
        GuardServerCommand::BudgetPoolSync {
            profile_id,
            local_date,
            pooled_used_seconds,
            banked_minutes,
            chore_bonus_minutes,
            parent_bonus_minutes,
            lease_seconds: _,
            lease_expires_at_epoch,
            pooled_app_used_seconds,
        } => {
            let ok = engine.apply_budget_pool_sync(
                &profile_id,
                &local_date,
                pooled_used_seconds,
                banked_minutes,
                chore_bonus_minutes,
                parent_bonus_minutes,
                lease_expires_at_epoch,
                &pooled_app_used_seconds,
            )?;
            Ok(vec![GuardAgentEvent::CommandAck {
                command: "budget_pool_sync".to_string(),
                ok,
                detail: if ok {
                    format!(
                        "Reconciled pooled budget for '{}' ({}s used)",
                        profile_id, pooled_used_seconds
                    )
                } else {
                    format!("Unknown profile '{}' or invalid date", profile_id)
                },
            }])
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
    set_private_dir_permissions(&config.data_dir).map_err(AgentError::Crypto)?;
    let dest = config.enrolled_profile_path();
    write_private_file_atomic(&dest, &raw_trailer).map_err(AgentError::Crypto)?;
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

/// Per-machine mTLS identity minted by the server when connecting via a reusable fleet
/// enrollment key (`use_hostname: true`). Persisted inside `<data_dir>/enrolled_identities/`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrolledIdentity {
    pub fleet_key_id: String,
    pub group_id: String,
    pub client_key_id: String,
    pub device_name: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

enum SessionOutcome {
    Disconnected,
    Enrolled(EnrolledIdentity),
    Revoked(String),
    Error(String),
}

pub fn detect_local_hostname() -> String {
    if let Ok(h) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    #[cfg(unix)]
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown-host".to_string()
}

pub fn load_or_create_machine_uid(data_dir: &Path) -> Option<String> {
    let id_path = data_dir.join("machine_uid");
    if let Ok(existing) = std::fs::read_to_string(&id_path) {
        let clean = existing.trim();
        if clean.len() >= 16
            && clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Some(clean.to_string());
        }
    }
    let _ = std::fs::create_dir_all(data_dir);
    if let Err(e) = set_private_dir_permissions(data_dir) {
        tracing::warn!(error = %e, path = %data_dir.display(), "Failed to secure data dir before writing machine_uid");
    }
    let mut bytes = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut bytes).is_err() {
        return None;
    }
    let generated = hex::encode(bytes);
    if let Err(e) = write_private_file_atomic(&id_path, generated.as_bytes()) {
        tracing::warn!(error = %e, path = %id_path.display(), "Failed to persist machine_uid securely");
    }
    Some(generated)
}

pub fn enrolled_identity_path(data_dir: &Path, fleet_key_id: &str) -> Option<PathBuf> {
    let short: String = fleet_key_id
        .strip_prefix("key_")
        .unwrap_or(fleet_key_id)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if short.is_empty() {
        return None;
    }
    Some(
        data_dir
            .join("enrolled_identities")
            .join(format!("{}.json", short)),
    )
}

pub fn load_enrolled_identity(
    data_dir: &Path,
    fleet_key_id: &str,
    group_id: &str,
) -> Option<EnrolledIdentity> {
    let path = enrolled_identity_path(data_dir, fleet_key_id)?;
    let raw = std::fs::read_to_string(path).ok()?;
    let id: EnrolledIdentity = serde_json::from_str(&raw).ok()?;
    if id.fleet_key_id != fleet_key_id || id.group_id != group_id {
        return None;
    }
    if id.client_cert_pem.trim().is_empty() || id.client_key_pem.trim().is_empty() {
        return None;
    }
    Some(id)
}

pub fn save_enrolled_identity(
    data_dir: &Path,
    id: &EnrolledIdentity,
) -> Result<(), AgentError> {
    let path = enrolled_identity_path(data_dir, &id.fleet_key_id)
        .ok_or_else(|| AgentError::Tunnel("Invalid fleet_key_id for enrolled identity".to_string()))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        set_private_dir_permissions(parent).map_err(AgentError::Crypto)?;
    }
    let json = serde_json::to_vec_pretty(id)?;
    write_private_file_atomic(&path, &json).map_err(AgentError::Crypto)?;
    Ok(())
}

pub fn remove_enrolled_identity(data_dir: &Path, fleet_key_id: &str) {
    if let Some(path) = enrolled_identity_path(data_dir, fleet_key_id) {
        let _ = std::fs::remove_file(path);
    }
}

/// Attempt to load and cryptographically verify a `StampedClientConfig` in priority order:
/// 1. Explicit `config.tunnel.profile_path` (`.tethercfg` or raw `TTHCFG01` trailer)
/// 2. Persisted `config.enrolled_profile_path()` (`C:\ProgramData\TetherGuard\enrolled.tethercfg`)
/// 3. Signed `TTHCFG01` trailer embedded directly in the running `guard-agent.exe`
///
/// Returns `Ok(None)` when operating in standalone/offline mode without a configured server profile.
pub fn load_stamped_client_config(
    config: &AgentConfig,
) -> Result<Option<StampedClientConfig>, AgentError> {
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
    Ok(Some(stamped))
}

fn build_tunnel_config_for_stamped(
    stamped: &StampedClientConfig,
    data_dir: &Path,
) -> Result<(TunnelClientConfig, Option<EnrolledIdentity>), AgentError> {
    let mut effective = stamped.clone();
    let enrolled = if effective.use_hostname {
        load_enrolled_identity(data_dir, &effective.client_key_id, &effective.group_id)
    } else {
        None
    };
    if let Some(ref e) = enrolled {
        effective.client_cert_pem = e.client_cert_pem.clone();
        effective.client_key_pem = e.client_key_pem.clone();
    }
    let tls_cfg = build_tls_client_config_for_stamped(&effective).map_err(AgentError::Tunnel)?;
    let tunnel_cfg = TunnelClientConfig::new(
        effective.server_addr,
        effective.fallback_server_addr,
        effective.server_sni,
        tls_cfg,
    );
    Ok((tunnel_cfg, enrolled))
}

/// Attempt to load an mTLS `TunnelClientConfig` (substituting any locally persisted fleet
/// enrollment identity when `use_hostname` is true).
pub fn load_tunnel_client_config(
    config: &AgentConfig,
) -> Result<Option<TunnelClientConfig>, AgentError> {
    let Some(stamped) = load_stamped_client_config(config)? else {
        return Ok(None);
    };
    let (tunnel_cfg, _) = build_tunnel_config_for_stamped(&stamped, &config.data_dir)?;
    Ok(Some(tunnel_cfg))
}

const MAX_CACHED_ADDRS_PER_ENDPOINT: usize = 4;

/// Split a `host:port`, `ipv4:port`, or `[ipv6]:port` endpoint string into `(host, port)`.
pub fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        let clean_host = host.trim();
        if clean_host.is_empty() {
            return None;
        }
        return Some((clean_host.to_string(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    let clean_host = host.trim().trim_end_matches('.');
    if clean_host.is_empty() {
        return None;
    }
    Some((clean_host.to_string(), port))
}

/// Return `true` when `addr` is already an IPv4 or IPv6 literal endpoint (e.g., `192.168.1.10:9443`).
pub fn is_ip_literal_endpoint(addr: &str) -> bool {
    split_host_port(addr)
        .map(|(h, _)| h.parse::<IpAddr>().is_ok())
        .unwrap_or(false)
}

fn record_cached_addr_for_endpoint(store: &AgentStore, endpoint: &str, peer: SocketAddr) {
    if is_ip_literal_endpoint(endpoint) {
        return;
    }
    let peer_str = peer.to_string();
    let mut map = store.load_cached_server_ips().unwrap_or_default();
    let entry = map.entry(endpoint.trim().to_string()).or_default();
    if entry.first().map(String::as_str) == Some(peer_str.as_str()) {
        return;
    }
    entry.retain(|s| s != &peer_str);
    entry.insert(0, peer_str);
    entry.truncate(MAX_CACHED_ADDRS_PER_ENDPOINT);
    if let Err(e) = store.save_cached_server_ips(&map, now_unix_epoch()) {
        tracing::debug!(error = %e, "Failed to persist cached server IP");
    }
}

/// Pre-resolve DNS endpoints (bounded 3s per host) and cache resolved `ip:port` entries in the
/// encrypted local SQLite store BEFORE the embedded DNS proxy takes over host adapters.
pub async fn warm_server_ip_cache(endpoints: &[String], store: &AgentStore, now_epoch: u64) {
    let mut map = store.load_cached_server_ips().unwrap_or_default();
    let mut changed = false;

    for raw in endpoints {
        let ep = raw.trim();
        if ep.is_empty() || is_ip_literal_endpoint(ep) {
            continue;
        }
        let lookup_res = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(ep)).await;
        if let Ok(Ok(addrs)) = lookup_res {
            let mut resolved = Vec::new();
            for sa in addrs {
                let s = sa.to_string();
                if !resolved.contains(&s) {
                    resolved.push(s);
                }
                if resolved.len() >= MAX_CACHED_ADDRS_PER_ENDPOINT {
                    break;
                }
            }
            if !resolved.is_empty() && map.get(ep) != Some(&resolved) {
                map.insert(ep.to_string(), resolved);
                changed = true;
            }
        }
    }

    if changed {
        if let Err(e) = store.save_cached_server_ips(&map, now_epoch) {
            tracing::debug!(error = %e, "Failed to persist pre-warmed server IP cache");
        }
    }
}

/// Connect via pinned TLS 1.3 mTLS to `endpoint` using `tunnel_cfg.server_sni`.
/// On success for a DNS hostname, updates the encrypted last-known-IP cache.
/// On failure for a DNS hostname, retries any cached `ip:port` fallbacks using the same `server_sni`.
pub async fn connect_mtls_with_cached_fallback(
    endpoint: &str,
    tunnel_cfg: &TunnelClientConfig,
    store: &AgentStore,
) -> Result<(FramedTunnel<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>, Option<SocketAddr>), String> {
    match connect_mtls_stream(
        endpoint,
        &tunnel_cfg.server_sni,
        Arc::clone(&tunnel_cfg.tls_config),
        tunnel_cfg.connect_timeout,
        tunnel_cfg.handshake_timeout,
    )
    .await
    {
        Ok(stream) => {
            let peer = stream.get_ref().0.peer_addr().ok();
            if let Some(sa) = peer {
                record_cached_addr_for_endpoint(store, endpoint, sa);
            }
            Ok((FramedTunnel::new(stream), peer))
        }
        Err(primary_err) => {
            if is_ip_literal_endpoint(endpoint) {
                return Err(primary_err);
            }
            let cached = store
                .load_cached_server_ips()
                .ok()
                .and_then(|m| m.get(endpoint.trim()).cloned())
                .unwrap_or_default();
            if cached.is_empty() {
                return Err(primary_err);
            }
            for fallback_ip in &cached {
                match connect_mtls_stream(
                    fallback_ip,
                    &tunnel_cfg.server_sni,
                    Arc::clone(&tunnel_cfg.tls_config),
                    tunnel_cfg.connect_timeout,
                    tunnel_cfg.handshake_timeout,
                )
                .await
                {
                    Ok(stream) => {
                        let peer = stream.get_ref().0.peer_addr().ok();
                        tracing::info!(
                            endpoint = %endpoint,
                            fallback_ip = %fallback_ip,
                            "Connected to guard-server via cached last-known IP fallback"
                        );
                        if let Some(sa) = peer {
                            record_cached_addr_for_endpoint(store, endpoint, sa);
                        }
                        return Ok((FramedTunnel::new(stream), peer));
                    }
                    Err(fb_err) => {
                        tracing::debug!(
                            endpoint = %endpoint,
                            fallback_ip = %fallback_ip,
                            error = %fb_err,
                            "Cached IP fallback attempt failed"
                        );
                    }
                }
            }
            Err(format!(
                "{} (cached IP fallback(s) {:?} also failed)",
                primary_err, cached
            ))
        }
    }
}

/// Persistent outbound mTLS 1.3 reverse-tunnel loop with exponential backoff, offline outbox drain,
/// and live `GuardServerCommand` dispatch.
pub async fn run_tunnel_loop(
    tunnel_cfg: TunnelClientConfig,
    engine: Arc<Mutex<EnforcementEngine>>,
    heartbeat_interval: Duration,
    shutdown: CancellationToken,
) {
    run_tunnel_loop_with_runner(
        tunnel_cfg,
        engine,
        heartbeat_interval,
        shutdown,
        Arc::new(NativeLockdownRunner),
    )
    .await;
}

/// Same as `run_tunnel_loop` with an injectable `LockdownRunner` (used in E2E tests).
pub async fn run_tunnel_loop_with_runner(
    tunnel_cfg: TunnelClientConfig,
    engine: Arc<Mutex<EnforcementEngine>>,
    heartbeat_interval: Duration,
    shutdown: CancellationToken,
    lockdown_runner: Arc<dyn LockdownRunner>,
) {
    let mut backoff = ReconnectBackoff::new(2, 60, Duration::from_secs(30));
    let store = engine.lock().await.store().clone();

    while !shutdown.is_cancelled() {
        let Some(endpoint) = backoff.current_endpoint(&tunnel_cfg.endpoints) else {
            break;
        };
        let endpoint = endpoint.to_string();
        let started = Instant::now();

        match connect_mtls_with_cached_fallback(&endpoint, &tunnel_cfg, &store).await {
            Ok((framed, _peer)) => {
                tracing::info!(endpoint = %endpoint, "Connected to guard-server via mTLS 1.3");
                match drive_tunnel_session(
                    framed,
                    &engine,
                    None,
                    Some(endpoint.as_str()),
                    heartbeat_interval,
                    &shutdown,
                    Arc::clone(&lockdown_runner),
                )
                .await
                {
                    SessionOutcome::Disconnected => {}
                    SessionOutcome::Enrolled(_) => {
                        tracing::info!("Received EnrollIdentity in non-stamped tunnel loop");
                    }
                    SessionOutcome::Revoked(reason) => {
                        tracing::warn!(endpoint = %endpoint, reason = %reason, "Server revoked tunnel session");
                    }
                    SessionOutcome::Error(e) => {
                        tracing::warn!(endpoint = %endpoint, error = %e, "mTLS tunnel session ended");
                    }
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

/// Persistent outbound mTLS 1.3 reverse-tunnel loop driven from a `StampedClientConfig` with
/// automatic reusable fleet enrollment (`use_hostname: true`) and revocation backoff.
pub async fn run_stamped_tunnel_loop(
    stamped: StampedClientConfig,
    data_dir: PathBuf,
    engine: Arc<Mutex<EnforcementEngine>>,
    heartbeat_interval: Duration,
    shutdown: CancellationToken,
) {
    let mut backoff = ReconnectBackoff::new(2, 60, Duration::from_secs(30));
    let store = engine.lock().await.store().clone();
    let lockdown_runner: Arc<dyn LockdownRunner> = Arc::new(NativeLockdownRunner);

    while !shutdown.is_cancelled() {
        let (tunnel_cfg, enrolled) = match build_tunnel_config_for_stamped(&stamped, &data_dir) {
            Ok(pair) => pair,
            Err(e) => {
                tracing::error!(error = %e, "Failed to build mTLS client config");
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                }
            }
        };
        if let Some(ref e) = enrolled {
            engine.lock().await.set_machine_id(e.device_name.clone());
        }

        let Some(endpoint) = backoff.current_endpoint(&tunnel_cfg.endpoints) else {
            break;
        };
        let endpoint = endpoint.to_string();
        let started = Instant::now();

        let wait = match connect_mtls_with_cached_fallback(&endpoint, &tunnel_cfg, &store).await {
            Ok((framed, _peer)) => {
                tracing::info!(endpoint = %endpoint, "Connected to guard-server via mTLS 1.3");
                let fleet_ctx = if stamped.use_hostname && enrolled.is_none() {
                    Some((stamped.client_key_id.as_str(), stamped.group_id.as_str()))
                } else {
                    None
                };
                match drive_tunnel_session(
                    framed,
                    &engine,
                    fleet_ctx,
                    Some(endpoint.as_str()),
                    heartbeat_interval,
                    &shutdown,
                    Arc::clone(&lockdown_runner),
                )
                .await
                {
                    SessionOutcome::Enrolled(new_id) => {
                        if let Err(e) = save_enrolled_identity(&data_dir, &new_id) {
                            tracing::error!(error = %e, "Failed to persist enrolled mTLS identity");
                            Duration::from_secs(10)
                        } else {
                            tracing::info!(
                                device_name = %new_id.device_name,
                                client_key_id = %new_id.client_key_id,
                                "Enrolled machine via fleet installer; reconnecting with dedicated mTLS identity"
                            );
                            engine
                                .lock()
                                .await
                                .set_machine_id(new_id.device_name.clone());
                            backoff = ReconnectBackoff::new(2, 60, Duration::from_secs(30));
                            continue;
                        }
                    }
                    SessionOutcome::Revoked(reason) => {
                        tracing::warn!(
                            endpoint = %endpoint,
                            reason = %reason,
                            "Enrollment or client key rejected by server"
                        );
                        Duration::from_secs(30)
                    }
                    SessionOutcome::Disconnected => {
                        backoff.on_disconnect(started.elapsed(), tunnel_cfg.endpoints.len())
                    }
                    SessionOutcome::Error(e) => {
                        tracing::warn!(endpoint = %endpoint, error = %e, "mTLS tunnel session ended");
                        backoff.on_disconnect(started.elapsed(), tunnel_cfg.endpoints.len())
                    }
                }
            }
            Err(e) => {
                tracing::warn!(endpoint = %endpoint, error = %e, "mTLS tunnel connect failed");
                backoff.on_disconnect(started.elapsed(), tunnel_cfg.endpoints.len())
            }
        };

        if shutdown.is_cancelled() {
            break;
        }

        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

async fn drive_tunnel_session<S>(
    framed: tether_core::FramedTunnel<S>,
    engine: &Arc<Mutex<EnforcementEngine>>,
    fleet_ctx: Option<(&str, &str)>,
    active_endpoint: Option<&str>,
    heartbeat_interval: Duration,
    shutdown: &CancellationToken,
    lockdown_runner: Arc<dyn LockdownRunner>,
) -> SessionOutcome
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = framed.into_split();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<WireFrame>(128);
    let (video_tx, mut video_rx) = tokio::sync::mpsc::channel::<WireFrame>(8);
    let session_cancel = shutdown.child_token();
    let lockdown_gate = Arc::new(tokio::sync::Semaphore::new(1));
    let mut remote_mgr =
        crate::remote_session::RemoteSessionManager::new(out_tx.clone(), video_tx);

    // Dedicated writer task: uses `biased;` select so control, heartbeat, terminal, and file
    // frames always take priority over video frames under congestion.
    let writer_cancel = session_cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                ctrl = out_rx.recv() => match ctrl {
                    Some(f) => f,
                    None => break,
                },
                vid = video_rx.recv() => match vid {
                    Some(f) => f,
                    None => continue,
                },
            };
            if tether_core::write_frame(&mut writer, &frame).await.is_err() {
                writer_cancel.cancel();
                break;
            }
        }
    });

    // Send initial Hello frame followed immediately by AccountInventory (skip inventory during
    // fleet auto-enrollment handshake so the server only issues EnrollIdentity).
    let (hello, last_inventory) = {
        let guard = engine.lock().await;
        let data_dir = guard.config().data_dir.clone();
        let hello = GuardAgentEvent::Hello {
            machine_id: guard.config().machine_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            active_revision_id: guard.store().load_active_revision_id().ok().flatten(),
            hostname: Some(detect_local_hostname()),
            hardware_machine_id: load_or_create_machine_uid(&data_dir),
        };
        let inv: Vec<ReportedAccount> = if fleet_ctx.is_some() {
            Vec::new()
        } else {
            guard.collect_account_inventory().unwrap_or_default()
        };
        (hello, inv)
    };
    let hello_frame = match WireFrame::control(&hello) {
        Ok(f) => f,
        Err(e) => {
            session_cancel.cancel();
            drop(out_tx);
            let _ = writer_task.await;
            return SessionOutcome::Error(e);
        }
    };
    if out_tx.send(hello_frame).await.is_err() {
        session_cancel.cancel();
        drop(out_tx);
        let _ = writer_task.await;
        return SessionOutcome::Error("Tunnel writer closed before Hello".to_string());
    }
    if !last_inventory.is_empty() {
        let machine_id = engine.lock().await.config().machine_id.clone();
        let inv_ev = GuardAgentEvent::AccountInventory {
            machine_id,
            os_family: guard_policy::OsFamily::current(),
            arch: std::env::consts::ARCH.to_string(),
            accounts: last_inventory.clone(),
        };
        if let Ok(frame) = WireFrame::control(&inv_ev) {
            let _ = out_tx.send(frame).await;
        }
    }

    // Dedicated heartbeat task so periodic ticks NEVER cancel an in-flight `read_frame`.
    let hb_cancel = session_cancel.child_token();
    let hb_engine = Arc::clone(engine);
    let hb_tx = out_tx.clone();
    let mut hb_last_inventory = last_inventory;
    let hb_task_cancel = hb_cancel.clone();
    let is_fleet_enroll = fleet_ctx.is_some();
    let heartbeat_task = tokio::spawn(async move {
        if is_fleet_enroll {
            hb_task_cancel.cancelled().await;
            return;
        }
        let mut ticker = tokio::time::interval(heartbeat_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = hb_task_cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let (hb, pending, delta_reports, maybe_inv) = {
                        let mut guard = hb_engine.lock().await;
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
                        let delta_reports = guard.drain_usage_delta_reports().unwrap_or_default();
                        let current_inv = guard.collect_account_inventory().unwrap_or_default();
                        let inv_ev = if current_inv != hb_last_inventory && !current_inv.is_empty() {
                            hb_last_inventory = current_inv.clone();
                            Some(GuardAgentEvent::AccountInventory {
                                machine_id,
                                os_family: guard_policy::OsFamily::current(),
                                arch: std::env::consts::ARCH.to_string(),
                                accounts: current_inv,
                            })
                        } else {
                            None
                        };
                        (hb, pending, delta_reports, inv_ev)
                    };
                    if let Ok(frame) = WireFrame::control(&hb) {
                        if hb_tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                    for delta_ev in delta_reports {
                        if let Ok(frame) = WireFrame::control(&delta_ev) {
                            if hb_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                    if let Some(inv_ev) = maybe_inv {
                        if let Ok(frame) = WireFrame::control(&inv_ev) {
                            if hb_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                    if !pending.is_empty() {
                        let batch = GuardAgentEvent::OutboxBatch { events: pending };
                        if let Ok(frame) = WireFrame::control(&batch) {
                            if hb_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let read_idle_timeout = if fleet_ctx.is_some() {
        Duration::from_secs(15)
    } else {
        heartbeat_interval
            .saturating_mul(3)
            .max(Duration::from_secs(30))
    };

    let mut outcome = SessionOutcome::Disconnected;
    let mut trigger_shutdown = false;

    loop {
        let incoming = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = tether_core::read_frame_with_timeout(&mut reader, read_idle_timeout) => res,
        };
        let frame = match incoming {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                outcome = SessionOutcome::Error(e);
                break;
            }
        };
        if matches!(
            frame.frame_type,
            tether_core::FrameType::TerminalData | tether_core::FrameType::FileChunk
        ) {
            remote_mgr.handle_binary_frame(frame);
            continue;
        }
        let cmd: GuardServerCommand = match frame.parse_control() {
            Ok(c) => c,
            Err(e) => {
                outcome = SessionOutcome::Error(e);
                break;
            }
        };

        if let GuardServerCommand::RemoteSession { message } = cmd {
            if let Some(desktop_active) = remote_mgr.handle_control_message(message).await {
                let mut guard = engine.lock().await;
                let _ = guard.notify_remote_assistance_toast(desktop_active);
            }
            continue;
        }

        if let GuardServerCommand::EnrollIdentity {
            client_key_id,
            device_name,
            client_cert_pem,
            client_key_pem,
        } = cmd
        {
            let (fk, gid) = fleet_ctx.unwrap_or(("", ""));
            outcome = SessionOutcome::Enrolled(EnrolledIdentity {
                fleet_key_id: fk.to_string(),
                group_id: gid.to_string(),
                client_key_id,
                device_name,
                client_cert_pem,
                client_key_pem,
            });
            break;
        }
        if let GuardServerCommand::Revoked { reason } = cmd {
            outcome = SessionOutcome::Revoked(reason);
            break;
        }
        if let GuardServerCommand::RunLockdown {
            request_id,
            action,
            kid_accounts,
            exempt_admin_accounts,
            allow_lan_dns,
            block_all_downloads,
            allowed_extension_ids,
        } = cmd
        {
            let permit = match lockdown_gate.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let machine_id = engine.lock().await.config().machine_id.clone();
                    let busy_ev = GuardAgentEvent::LockdownResult {
                        report: LockdownStatusReport {
                            machine_id,
                            request_id,
                            action,
                            os_family: OsFamily::current(),
                            ok: false,
                            compliant: None,
                            summary: "Another lockdown operation is already in progress on this machine.".to_string(),
                            output_excerpt: String::new(),
                            manual_steps_note: None,
                            kid_accounts: Vec::new(),
                            executed_at_epoch: now_unix_epoch(),
                        },
                    };
                    if let Ok(frame) = WireFrame::control(&busy_ev) {
                        let _ = out_tx.send(frame).await;
                    }
                    continue;
                }
            };

            let (server_host, server_tunnel_port) = active_endpoint
                .and_then(split_host_port)
                .map(|(h, p)| (Some(h), p))
                .unwrap_or((None, 9443));
            let ctx = {
                let guard = engine.lock().await;
                let cfg = guard.config();
                let admin_usernames: Vec<String> = guard
                    .collect_account_inventory()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|a| a.is_admin)
                    .map(|a| a.username)
                    .collect();
                let agent_binary_path = std::env::current_exe()
                    .unwrap_or_else(|_| cfg.installed_binary_path());
                let upstream_dns_ips: Vec<String> = guard
                    .dns_config()
                    .upstream_bootstrap_ips
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect();
                LockdownRequestContext {
                    machine_id: cfg.machine_id.clone(),
                    request_id,
                    action,
                    data_dir: cfg.data_dir.clone(),
                    service_name: cfg.service_name.clone(),
                    agent_binary_path,
                    server_host: server_host
                        .or_else(|| cfg.tunnel.server_hostname.clone()),
                    server_tunnel_port,
                    upstream_dns_ips,
                    kid_accounts,
                    admin_usernames,
                    exempt_admin_accounts,
                    allow_lan_dns,
                    block_all_downloads,
                    allowed_extension_ids,
                }
            };

            let runner = Arc::clone(&lockdown_runner);
            let tx_clone = out_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let report = tokio::task::spawn_blocking(move || runner.run(&ctx)).await;
                if let Ok(report) = report {
                    let ev = GuardAgentEvent::LockdownResult { report };
                    if let Ok(frame) = WireFrame::control(&ev) {
                        let _ = tx_clone.send(frame).await;
                    }
                }
            });
            continue;
        }

        let now_epoch = now_unix_epoch();
        let now_dt = current_local_datetime();
        let (replies, restart_pending) = {
            let mut guard = engine.lock().await;
            match dispatch_server_command(&mut guard, cmd, now_dt, now_epoch) {
                Ok(reps) => (reps, guard.pending_update_restart().is_some()),
                Err(e) => {
                    outcome = SessionOutcome::Error(e.to_string());
                    break;
                }
            }
        };
        let mut send_failed = false;
        for reply in replies {
            let reply_frame = match WireFrame::control(&reply) {
                Ok(f) => f,
                Err(e) => {
                    outcome = SessionOutcome::Error(e);
                    send_failed = true;
                    break;
                }
            };
            if out_tx.send(reply_frame).await.is_err() {
                outcome = SessionOutcome::Error("Tunnel writer closed".to_string());
                send_failed = true;
                break;
            }
        }
        if send_failed {
            break;
        }
        if restart_pending {
            trigger_shutdown = true;
            break;
        }
    }

    // Orderly teardown: stop remote assistance streams/PTYs/transfers and drop remote_mgr
    // BEFORE awaiting writer_task so its internal adapter task releases its `out_tx` clone.
    remote_mgr.shutdown_all();
    drop(remote_mgr);
    hb_cancel.cancel();
    let _ = heartbeat_task.await;
    drop(out_tx);
    let _ = writer_task.await;
    if trigger_shutdown {
        shutdown.cancel();
    }
    outcome
}

fn now_unix_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "guard-agent-tunnel-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn machine_uid_persists_and_reuses_value() {
        let dir = unique_temp_dir("uid");
        let first = load_or_create_machine_uid(&dir).expect("first uid");
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        let second = load_or_create_machine_uid(&dir).expect("second uid");
        assert_eq!(first, second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrolled_identity_round_trip_and_removal() {
        let dir = unique_temp_dir("enrolled");
        let id = EnrolledIdentity {
            fleet_key_id: "key_fleet01".to_string(),
            group_id: "grp_home".to_string(),
            client_key_id: "key_pc01".to_string(),
            device_name: "KIDS-PC-1".to_string(),
            client_cert_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
                .to_string(),
            client_key_pem: "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n"
                .to_string(),
        };
        save_enrolled_identity(&dir, &id).expect("save enrolled identity");
        let loaded = load_enrolled_identity(&dir, "key_fleet01", "grp_home").expect("load");
        assert_eq!(loaded, id);
        assert!(load_enrolled_identity(&dir, "key_fleet01", "grp_other").is_none());
        assert!(load_enrolled_identity(&dir, "key_other", "grp_home").is_none());

        remove_enrolled_identity(&dir, "key_fleet01");
        assert!(load_enrolled_identity(&dir, "key_fleet01", "grp_home").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_tunnel_client_config_prefers_enrolled_identity_for_fleet_key() {
        let dir = unique_temp_dir("fleet_pref");
        let mk = Arc::new(tether_core::MasterKey::from_raw_bytes(
            [0x33u8; 32],
            tether_core::MasterKeySource::Memory,
        ));
        let mut pki = tether_core::PkiStore::load_or_create(&dir.join("pki"), mk).unwrap();
        let grp = pki
            .create_group("Family".to_string(), "".to_string(), None)
            .unwrap();
        let (fleet_rec, profile) = pki
            .mint_signed_profile_ex(
                &grp.id,
                "".to_string(),
                "fleet".to_string(),
                "127.0.0.1:9443".to_string(),
                Some("127.0.0.1:443".to_string()),
                tether_core::DesktopCodec::Auto,
                true,
                true,
                Some(24),
                Some(5),
            )
            .unwrap();
        let profile_path = dir.join("fleet.tethercfg");
        std::fs::write(&profile_path, serde_json::to_vec(&profile).unwrap()).unwrap();

        let (pc_rec, pc_cert, pc_key) = pki
            .enroll_device_from_fleet_key(&fleet_rec.id, "PC-ONE", Some("uid-1234567890abcdef".into()))
            .unwrap();

        let mut cfg = AgentConfig::default();
        cfg.data_dir = dir.clone();
        cfg.tunnel.profile_path = Some(profile_path);

        // Before enrollment, uses fleet key cleanly.
        let before = load_tunnel_client_config(&cfg).unwrap().expect("tunnel cfg");
        assert_eq!(before.endpoints.len(), 2);

        // Persist enrolled identity; verify load_tunnel_client_config switches to it cleanly.
        save_enrolled_identity(
            &dir,
            &EnrolledIdentity {
                fleet_key_id: fleet_rec.id.clone(),
                group_id: grp.id.clone(),
                client_key_id: pc_rec.id,
                device_name: pc_rec.device_name,
                client_cert_pem: pc_cert,
                client_key_pem: pc_key,
            },
        )
        .unwrap();
        let after = load_tunnel_client_config(&cfg).unwrap().expect("tunnel cfg after");
        assert_eq!(after.endpoints.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_host_port_and_ip_literal_detection() {
        assert_eq!(
            split_host_port("guard.example.com:443"),
            Some(("guard.example.com".to_string(), 443))
        );
        assert_eq!(
            split_host_port("192.168.1.10:9443"),
            Some(("192.168.1.10".to_string(), 9443))
        );
        assert_eq!(
            split_host_port("[::1]:8443"),
            Some(("::1".to_string(), 8443))
        );
        assert!(!is_ip_literal_endpoint("guard.example.com:443"));
        assert!(is_ip_literal_endpoint("192.168.1.10:9443"));
        assert!(is_ip_literal_endpoint("[::1]:8443"));
    }

    #[tokio::test]
    async fn cached_ip_fallback_connects_when_dns_hostname_fails() {
        let dir = unique_temp_dir("cached_ip_fb");
        let mk = tether_core::MasterKey::from_raw_bytes(
            [0x44u8; 32],
            tether_core::MasterKeySource::Memory,
        );
        let mut pki = tether_core::PkiStore::load_or_create(&dir.join("pki"), Arc::new(mk.clone()))
            .unwrap();
        let grp = pki
            .create_group("Family".to_string(), "".to_string(), None)
            .unwrap();
        let (_rec, profile) = pki
            .mint_signed_profile_ex(
                &grp.id,
                "PC-FB".to_string(),
                "test".to_string(),
                "unresolvable.tetherguard.invalid:9443".to_string(),
                None,
                tether_core::DesktopCodec::Auto,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        let stamped =
            tether_core::verify_signed_profile(&profile).expect("verify signed profile");
        let server_tls = pki.get_group_tls_config(&grp.id).expect("group server tls");
        let client_tls =
            build_tls_client_config_for_stamped(&stamped).expect("client tls");
        let mut tunnel_cfg = TunnelClientConfig::new(
            stamped.server_addr.clone(),
            None,
            stamped.server_sni.clone(),
            client_tls,
        );
        tunnel_cfg.connect_timeout = Duration::from_secs(3);
        tunnel_cfg.handshake_timeout = Duration::from_secs(3);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let inspected =
                tether_core::accept_client_hello(sock, Duration::from_secs(5))
                    .await
                    .expect("accept hello");
            assert_eq!(inspected.group_id, grp.id);
            let _accepted = tether_core::complete_mtls_handshake(
                inspected.start_handshake,
                server_tls,
                Duration::from_secs(5),
                &inspected.peer_addr,
                &inspected.peer_ip,
                &inspected.group_id,
            )
            .await
            .expect("complete mtls");
        });

        let store = AgentStore::open_in_memory(mk).unwrap();
        let mut cache = std::collections::BTreeMap::new();
        cache.insert(
            "unresolvable.tetherguard.invalid:9443".to_string(),
            vec![addr.to_string()],
        );
        store.save_cached_server_ips(&cache, 1_766_500_000).unwrap();
        assert_eq!(store.load_cached_server_ips().unwrap(), cache);

        let (_framed, peer) = connect_mtls_with_cached_fallback(
            "unresolvable.tetherguard.invalid:9443",
            &tunnel_cfg,
            &store,
        )
        .await
        .expect("cached IP fallback must succeed");
        assert_eq!(peer, Some(addr));

        accept_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
