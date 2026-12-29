use crate::auth::now_unix_epoch;
use crate::error::ServerError;
use crate::event_bus::{DomainEventKind, ServerEvent};
use crate::state::{AgentUpdateStatusView, AppState};
use crate::storage::{
    str_to_severity, DiscoveredAccountRecord, MachineRecord, ProfileDailyPool,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use guard_policy::{
    bind_discovered_account, evaluate_budget, extract_basename, find_account_override,
    is_default_windows_system_or_builtin_account, is_exempt_admin_or_system, normalize_sid,
    parse_update_target, AgentUpdateManifest, AllowInstallsClaims, BindOutcome, DnsProxyConfig,
    GuardAgentEvent, GuardServerCommand, HardwareControlsConfig, KidProfile, LocalDate,
    OutboxEvent, PolicyDocument, ReportedAccount, Severity, SignedAgentUpdate,
    SignedAllowInstallsToken,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tether_core::{
    accept_client_hello, complete_mtls_handshake, read_frame_with_timeout, write_frame,
    FramedTunnel, HandshakeRateLimiter, InspectedClientHello, WireFrame,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Viewer sink receiving remote assistance frames forwarded from an online `guard-agent`.
/// Video frames use a separate bounded channel (`try_send`) so slow browsers never stall
/// control, terminal, or file-transfer traffic.
#[derive(Clone)]
pub struct RemoteViewerSink {
    pub viewer_id: u64,
    pub ctrl_tx: mpsc::Sender<WireFrame>,
    pub video_tx: mpsc::Sender<WireFrame>,
}

#[derive(Clone)]
pub struct ConnectedAgent {
    pub machine_id: String,
    pub key_id: String,
    pub group_id: String,
    pub cert_sha256: String,
    pub peer_addr: String,
    pub tx: mpsc::Sender<GuardServerCommand>,
    pub raw_tx: mpsc::Sender<WireFrame>,
    pub remote_viewer: Arc<RwLock<Option<RemoteViewerSink>>>,
    pub cancel: CancellationToken,
}

/// Concurrent registry of currently connected `guard-agent` mTLS reverse-tunnel sessions.
#[derive(Clone, Default)]
pub struct AgentRegistry {
    inner: Arc<RwLock<HashMap<String, ConnectedAgent>>>,
}

impl AgentRegistry {
    pub async fn register(&self, agent: ConnectedAgent) {
        let mut map = self.inner.write().await;
        if let Some(prev) = map.insert(agent.machine_id.clone(), agent) {
            prev.cancel.cancel();
        }
    }

    pub async fn unregister_if_same_cert(&self, machine_id: &str, cert_sha256: &str) {
        let mut map = self.inner.write().await;
        let remove = map
            .get(machine_id)
            .map(|a| a.cert_sha256 == cert_sha256)
            .unwrap_or(false);
        if remove {
            map.remove(machine_id);
        }
    }

    pub async fn send_to_machine(&self, machine_id: &str, cmd: GuardServerCommand) -> bool {
        let sender = {
            let map = self.inner.read().await;
            map.get(machine_id).map(|a| a.tx.clone())
        };
        match sender {
            Some(tx) => tx.send(cmd).await.is_ok(),
            None => false,
        }
    }

    pub async fn send_raw_to_machine(&self, machine_id: &str, frame: WireFrame) -> bool {
        let sender = {
            let map = self.inner.read().await;
            map.get(machine_id).map(|a| a.raw_tx.clone())
        };
        match sender {
            Some(tx) => tx.send(frame).await.is_ok(),
            None => false,
        }
    }

    pub async fn attach_remote_viewer(&self, machine_id: &str, sink: RemoteViewerSink) -> bool {
        let slot = {
            let map = self.inner.read().await;
            map.get(machine_id).map(|a| Arc::clone(&a.remote_viewer))
        };
        match slot {
            Some(arc) => {
                let mut guard = arc.write().await;
                *guard = Some(sink);
                true
            }
            None => false,
        }
    }

    pub async fn detach_remote_viewer(&self, machine_id: &str, viewer_id: u64) {
        let slot = {
            let map = self.inner.read().await;
            map.get(machine_id).map(|a| Arc::clone(&a.remote_viewer))
        };
        if let Some(arc) = slot {
            let mut guard = arc.write().await;
            if guard.as_ref().map(|v| v.viewer_id) == Some(viewer_id) {
                *guard = None;
            }
        }
    }

    pub async fn broadcast(&self, cmd: GuardServerCommand) -> Vec<String> {
        let targets: Vec<(String, mpsc::Sender<GuardServerCommand>)> = {
            let map = self.inner.read().await;
            map.iter()
                .map(|(id, a)| (id.clone(), a.tx.clone()))
                .collect()
        };
        let mut sent = Vec::new();
        for (id, tx) in targets {
            if tx.send(cmd.clone()).await.is_ok() {
                sent.push(id);
            }
        }
        sent
    }

    pub async fn disconnect_by_key_id(&self, key_id: &str) -> Vec<String> {
        let mut disconnected = Vec::new();
        let mut map = self.inner.write().await;
        let matching: Vec<String> = map
            .iter()
            .filter(|(_, a)| a.key_id == key_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in matching {
            if let Some(agent) = map.remove(&id) {
                agent.cancel.cancel();
                disconnected.push(id);
            }
        }
        disconnected
    }

    pub async fn disconnect_by_group_id(&self, group_id: &str) -> Vec<String> {
        let mut disconnected = Vec::new();
        let mut map = self.inner.write().await;
        let matching: Vec<String> = map
            .iter()
            .filter(|(_, a)| a.group_id == group_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in matching {
            if let Some(agent) = map.remove(&id) {
                agent.cancel.cancel();
                disconnected.push(id);
            }
        }
        disconnected
    }

    pub async fn online_key_ids(&self) -> std::collections::HashSet<String> {
        let map = self.inner.read().await;
        map.values().map(|a| a.key_id.clone()).collect()
    }

    pub async fn disconnect_machine(&self, machine_id: &str) -> bool {
        let mut map = self.inner.write().await;
        if let Some(agent) = map.remove(machine_id) {
            agent.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub async fn online_machine_ids(&self) -> Vec<String> {
        let map = self.inner.read().await;
        map.keys().cloned().collect()
    }

    pub async fn is_key_online(&self, key_id: &str) -> bool {
        let map = self.inner.read().await;
        map.values().any(|a| a.key_id == key_id)
    }
}

/// Run the mTLS 1.3 reverse-tunnel listener backed by `tether-core` PKI and framed transport.
pub async fn run_tunnel_listener(
    listener: TcpListener,
    state: AppState,
    shutdown: CancellationToken,
) {
    let limiter = Arc::new(Mutex::new(HandshakeRateLimiter::new(
        20,
        Duration::from_secs(60),
        Duration::from_secs(30),
    )));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _peer)) => {
                        let st = state.clone();
                        let lim = Arc::clone(&limiter);
                        let sd = shutdown.child_token();
                        tokio::spawn(async move {
                            handle_incoming_tunnel(stream, st, lim, sd).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Tunnel TCP accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn handle_incoming_tunnel(
    stream: TcpStream,
    state: AppState,
    limiter: Arc<Mutex<HandshakeRateLimiter>>,
    shutdown: CancellationToken,
) {
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    {
        if let Ok(mut lim) = limiter.lock() {
            if lim.is_limited(&peer_ip) {
                tracing::warn!(peer_ip = %peer_ip, "Rate-limited mTLS handshake attempt");
                return;
            }
        }
    }

    let inspected = match accept_client_hello(stream, Duration::from_secs(10)).await {
        Ok(i) => i,
        Err(rej) => {
            if let Ok(mut lim) = limiter.lock() {
                let (_, should_audit) = lim.record_failure(&rej.peer_ip);
                if should_audit {
                    tracing::warn!(peer = %rej.peer_addr, reason = %rej.reason, "Rejected TLS ClientHello");
                }
            }
            return;
        }
    };

    handle_inspected_tunnel(inspected, state, limiter, shutdown).await;
}

/// Complete an mTLS 1.3 agent tunnel session from an already-inspected TLS `ClientHello`.
/// Used by both the dedicated mTLS tunnel listener and single-port SNI multiplexing on HTTPS.
pub async fn handle_inspected_tunnel(
    inspected: InspectedClientHello,
    state: AppState,
    limiter: Arc<Mutex<HandshakeRateLimiter>>,
    shutdown: CancellationToken,
) {
    {
        if let Ok(mut lim) = limiter.lock() {
            if lim.is_limited(&inspected.peer_ip) {
                tracing::warn!(peer_ip = %inspected.peer_ip, "Rate-limited mTLS handshake attempt");
                return;
            }
        }
    }

    let tls_cfg = {
        let Ok(pki) = state.pki.lock() else {
            return;
        };
        pki.get_group_tls_config(&inspected.group_id)
    };
    let Some(tls_cfg) = tls_cfg else {
        tracing::warn!(group_id = %inspected.group_id, "Unknown PKI group in SNI");
        return;
    };

    let accepted = match complete_mtls_handshake(
        inspected.start_handshake,
        tls_cfg,
        Duration::from_secs(10),
        &inspected.peer_addr,
        &inspected.peer_ip,
        &inspected.group_id,
    )
    .await
    {
        Ok(a) => a,
        Err(rej) => {
            if let Ok(mut lim) = limiter.lock() {
                let (_, should_audit) = lim.record_failure(&rej.peer_ip);
                if should_audit {
                    tracing::warn!(peer = %rej.peer_addr, reason = %rej.reason, "mTLS handshake failed");
                }
            }
            return;
        }
    };

    let auth_result = {
        let Ok(mut pki) = state.pki.lock() else {
            return;
        };
        match pki.authorize_client_cert(&inspected.group_id, &accepted.peer_cert_sha256) {
            Some((_grp, key_rec)) => {
                pki.promote_pending_cert_if_matched(&key_rec.id, &accepted.peer_cert_sha256);
                pki.record_client_activity(
                    &key_rec.id,
                    Some(&key_rec.device_name),
                    None,
                    Some(&inspected.peer_addr),
                );
                Some(key_rec)
            }
            None => None,
        }
    };

    let Some(key_rec) = auth_result else {
        tracing::warn!(
            peer = %inspected.peer_addr,
            cert = %accepted.peer_cert_sha256,
            "Rejected revoked or unauthorized client certificate"
        );
        return;
    };

    if let Ok(mut lim) = limiter.lock() {
        lim.clear(&inspected.peer_ip);
    }

    let (mut reader, mut writer) = FramedTunnel::new(accepted.stream).into_split();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<GuardServerCommand>(128);
    let (raw_tx, mut raw_rx) = mpsc::channel::<WireFrame>(128);
    let remote_viewer: Arc<RwLock<Option<RemoteViewerSink>>> = Arc::new(RwLock::new(None));
    let session_cancel = shutdown.child_token();

    let writer_cancel = session_cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = writer_cancel.cancelled() => break,
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    match WireFrame::control(&cmd) {
                        Ok(frame) => {
                            if write_frame(&mut writer, &frame).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "Failed to encode GuardServerCommand");
                        }
                    }
                }
                maybe_raw = raw_rx.recv() => {
                    let Some(frame) = maybe_raw else { continue };
                    if write_frame(&mut writer, &frame).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut bound_machine_id: Option<String> = None;
    let hb_idle_timeout = Duration::from_secs(
        state
            .config
            .agent_defaults
            .heartbeat_interval_secs
            .max(5)
            .saturating_mul(3)
            .max(30),
    );
    const INITIAL_HELLO_TIMEOUT: Duration = Duration::from_secs(15);

    loop {
        let idle_timeout = if bound_machine_id.is_some() {
            hb_idle_timeout
        } else {
            INITIAL_HELLO_TIMEOUT
        };
        let frame_res = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = read_frame_with_timeout(&mut reader, idle_timeout) => res,
        };

        let frame = match frame_res {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(peer = %inspected.peer_addr, error = %e, "Agent tunnel read ended");
                break;
            }
        };

        if matches!(
            frame.frame_type,
            tether_core::FrameType::DesktopFrame
                | tether_core::FrameType::TerminalData
                | tether_core::FrameType::FileChunk
        ) {
            let viewer_opt = remote_viewer.read().await.clone();
            if let Some(viewer) = viewer_opt {
                if frame.frame_type == tether_core::FrameType::DesktopFrame {
                    let _ = viewer.video_tx.try_send(frame);
                } else {
                    let _ = viewer.ctrl_tx.try_send(frame);
                }
            }
            continue;
        }

        let event: GuardAgentEvent = match frame.parse_control() {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!(peer = %inspected.peer_addr, error = %e, "Invalid GuardAgentEvent frame");
                continue;
            }
        };

        match event {
            GuardAgentEvent::Hello {
                machine_id,
                agent_version,
                active_revision_id,
                hostname,
                hardware_machine_id,
            } => {
                // Reusable "Use Computer Name" fleet enrollment key: mint a unique per-machine
                // Ed25519 mTLS identity and send it back over this encrypted tunnel, then close
                // after flushing so the agent reconnects with its dedicated identity.
                if key_rec.is_enrollment_key {
                    let effective_host = hostname
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&machine_id);
                    let enrolled = {
                        match state.pki.lock() {
                            Ok(mut pki) => {
                                let res = pki.enroll_device_from_fleet_key(
                                    &key_rec.id,
                                    effective_host,
                                    hardware_machine_id,
                                );
                                if res.is_ok() {
                                    pki.record_client_activity(
                                        &key_rec.id,
                                        Some(effective_host),
                                        None,
                                        Some(&inspected.peer_addr),
                                    );
                                }
                                res
                            }
                            Err(_) => Err("PKI store lock poisoned".to_string()),
                        }
                    };
                    match enrolled {
                        Ok((new_rec, cert_pem, key_pem)) => {
                            let now = now_unix_epoch();
                            let _ = state.record_audit(
                                "agent",
                                "Fleet Auto-Enroll",
                                "agent.auto_enrolled",
                                &new_rec.id,
                                json!({
                                    "device_name": new_rec.device_name,
                                    "via_fleet_key": key_rec.id,
                                    "group_id": new_rec.group_id,
                                    "peer_addr": inspected.peer_addr,
                                }),
                            );
                            let summary = format!(
                                "New device '{}' auto-enrolled via fleet key '{}' from {}",
                                new_rec.device_name, key_rec.id, inspected.peer_addr
                            );
                            let _ = state.emit_persisted_event(
                                DomainEventKind::AlertTriggered,
                                &new_rec.device_name,
                                None,
                                Some(Severity::Medium),
                                Some("fleet_device_enrolled"),
                                None,
                                now,
                                summary,
                                &json!({
                                    "key_id": new_rec.id,
                                    "device_name": new_rec.device_name,
                                    "via_fleet_key": key_rec.id,
                                    "group_id": new_rec.group_id,
                                    "peer_addr": inspected.peer_addr,
                                }),
                            );
                            let _ = cmd_tx
                                .send(GuardServerCommand::EnrollIdentity {
                                    client_key_id: new_rec.id,
                                    device_name: new_rec.device_name,
                                    client_cert_pem: cert_pem,
                                    client_key_pem: key_pem,
                                })
                                .await;
                        }
                        Err(reason) => {
                            let now = now_unix_epoch();
                            let _ = state.record_audit(
                                "agent",
                                "Fleet Auto-Enroll",
                                "agent.enroll_denied",
                                &key_rec.id,
                                json!({
                                    "hostname": effective_host,
                                    "peer_addr": inspected.peer_addr,
                                    "reason": reason,
                                }),
                            );
                            let summary = format!(
                                "Fleet enrollment denied for '{}' via key '{}': {}",
                                effective_host, key_rec.id, reason
                            );
                            let _ = state.emit_persisted_event(
                                DomainEventKind::TamperDetected,
                                effective_host,
                                None,
                                Some(Severity::High),
                                Some("fleet_enrollment_denied"),
                                None,
                                now,
                                summary,
                                &json!({
                                    "hostname": effective_host,
                                    "via_fleet_key": key_rec.id,
                                    "peer_addr": inspected.peer_addr,
                                    "reason": reason,
                                }),
                            );
                            let _ = cmd_tx
                                .send(GuardServerCommand::Revoked { reason })
                                .await;
                        }
                    }
                    // Flush the EnrollIdentity / Revoked frame cleanly before closing.
                    drop(cmd_tx);
                    let _ = tokio::time::timeout(Duration::from_secs(5), writer_task).await;
                    return;
                }

                if let Ok(mut pki) = state.pki.lock() {
                    pki.record_client_activity(
                        &key_rec.id,
                        hostname.as_deref().or(Some(&machine_id)),
                        None,
                        Some(&inspected.peer_addr),
                    );
                }

                let now = now_unix_epoch();
                bound_machine_id = Some(machine_id.clone());
                state
                    .agents
                    .register(ConnectedAgent {
                        machine_id: machine_id.clone(),
                        key_id: key_rec.id.clone(),
                        group_id: inspected.group_id.clone(),
                        cert_sha256: accepted.peer_cert_sha256.clone(),
                        peer_addr: inspected.peer_addr.clone(),
                        tx: cmd_tx.clone(),
                        raw_tx: raw_tx.clone(),
                        remote_viewer: Arc::clone(&remote_viewer),
                        cancel: session_cancel.clone(),
                    })
                    .await;

                let prev_machine = state.store.get_machine(&machine_id).ok().flatten();
                let rec = MachineRecord {
                    machine_id: machine_id.clone(),
                    group_id: inspected.group_id.clone(),
                    cert_sha256: accepted.peer_cert_sha256.clone(),
                    agent_version: agent_version.clone(),
                    active_revision_id: active_revision_id.clone(),
                    last_seen_epoch: now,
                    online: true,
                    offline_alerted: false,
                    os_family: prev_machine.as_ref().and_then(|m| m.os_family),
                    arch: prev_machine.and_then(|m| m.arch),
                };
                let _ = state.store.upsert_machine(&rec);
                state.event_bus.publish(ServerEvent::MachineStatusChanged {
                    machine_id: machine_id.clone(),
                    online: true,
                    agent_version: agent_version.clone(),
                    active_revision_id: active_revision_id.clone(),
                    last_seen_epoch: now,
                });

                // Mark any in-flight agent update as completed once the agent reconnects on the target version.
                {
                    let mut statuses = state.agent_update_statuses.write().await;
                    let completed = statuses.get(&machine_id).is_some_and(|st| {
                        matches!(st.stage.as_str(), "pushing" | "verifying" | "restarting")
                            && st
                                .version
                                .as_deref()
                                .is_some_and(|v| compare_semver_versions(&agent_version, v) != std::cmp::Ordering::Less)
                    });
                    if completed {
                        let done_view = AgentUpdateStatusView {
                            machine_id: machine_id.clone(),
                            version: Some(agent_version.clone()),
                            stage: "completed".to_string(),
                            ok: true,
                            detail: format!("Agent updated and reconnected on v{}", agent_version),
                            updated_at: now,
                        };
                        statuses.insert(machine_id.clone(), done_view.clone());
                        state.event_bus.publish(ServerEvent::AgentUpdateStatus {
                            machine_id: done_view.machine_id,
                            version: done_view.version,
                            stage: done_view.stage,
                            ok: done_view.ok,
                            detail: done_view.detail,
                            updated_at: done_view.updated_at,
                        });
                    }
                }

                // Always push authoritative server UTC time, offline TOTP secret, and TOFU Ed25519 pubkey on Hello.
                let _ = cmd_tx
                    .send(GuardServerCommand::ServerTimeSync {
                        server_utc_epoch: now,
                    })
                    .await;
                let _ = cmd_tx
                    .send(GuardServerCommand::SetParentSigningPubkey {
                        pubkey_hex: state.signing_key.public_key_hex(),
                    })
                    .await;
                if let Ok(secret) = state.current_offline_totp_secret() {
                    let _ = cmd_tx
                        .send(GuardServerCommand::SetOfflineTotpSecret {
                            secret_base32: secret,
                        })
                        .await;
                }

                // Reconcile policy & rules revisions on Hello.
                if let Ok((policy, server_rev)) = state.current_policy() {
                    if active_revision_id.as_deref() == Some(server_rev.as_str()) {
                        if state.take_matching_pending_revision(&machine_id, &server_rev) {
                            let _ = cmd_tx
                                .send(GuardServerCommand::AckPolicyRevision {
                                    revision_id: server_rev,
                                })
                                .await;
                        }
                    } else {
                        let dns_cfg = state.current_dns_config().ok();
                        state.mark_pending_revision(&machine_id, &server_rev);
                        let _ = cmd_tx
                            .send(GuardServerCommand::PolicyPush {
                                revision_id: server_rev,
                                policy,
                                dns_config: dns_cfg,
                            })
                            .await;
                    }
                }
                if let Ok(rules_toml) = state.current_rules_toml() {
                    let _ = cmd_tx
                        .send(GuardServerCommand::RulesPush { rules_toml })
                        .await;
                }

                // Immediately push today's authoritative pooled budget state for profiles bound on this machine.
                if let Ok((policy, _)) = state.current_policy() {
                    let today = current_local_date_str();
                    for prof in &policy.profiles {
                        let bound_here = prof
                            .bound_accounts
                            .iter()
                            .any(|b| b.machine_id == machine_id)
                            || state
                                .store
                                .list_discovered_accounts(Some(&machine_id), false)
                                .ok()
                                .is_some_and(|accts| {
                                    accts.iter().any(|a| {
                                        a.bound_profile_id.as_deref()
                                            == Some(prof.profile_id.as_str())
                                    })
                                });
                        if bound_here {
                            if let Ok(Some(pool)) =
                                state.store.get_profile_daily_pool(&prof.profile_id, &today)
                            {
                                let sync_cmd =
                                    build_budget_pool_sync_cmd(&policy, prof, &pool, now);
                                let _ = cmd_tx.send(sync_cmd).await;
                            }
                        }
                    }
                }

                // Trigger optional auto-update on connect if enabled and OS/arch are already known.
                maybe_spawn_auto_update_on_connect(&state, &machine_id);
            }
            GuardAgentEvent::AccountInventory {
                machine_id,
                accounts,
                os_family,
                arch,
            } => {
                let effective_mid = if machine_id.trim().is_empty() {
                    bound_machine_id
                        .clone()
                        .unwrap_or_else(|| key_rec.device_name.clone())
                } else {
                    machine_id
                };
                
                if let Ok(Some(mut m)) = state.store.get_machine(&effective_mid) {
                    m.os_family = Some(os_family);
                    if !arch.trim().is_empty() {
                        m.arch = Some(arch.trim().to_string());
                    }
                    let _ = state.store.upsert_machine(&m);
                }
                match process_account_inventory(
                    &state,
                    &effective_mid,
                    &accounts,
                    now_unix_epoch(),
                    os_family,
                ) {
                    Ok(Some((new_rev, updated_policy))) => {
                        let dns_cfg = state.current_dns_config().ok();
                        state.mark_pending_revision(&effective_mid, &new_rev);
                        let _ = cmd_tx
                            .send(GuardServerCommand::PolicyPush {
                                revision_id: new_rev,
                                policy: updated_policy.clone(),
                                dns_config: dns_cfg,
                            })
                            .await;
                        // Immediately follow new auto-bindings with today's authoritative BudgetPoolSync.
                        let now = now_unix_epoch();
                        let today = current_local_date_str();
                        for prof in &updated_policy.profiles {
                            let bound_here = prof
                                .bound_accounts
                                .iter()
                                .any(|b| b.machine_id == effective_mid);
                            if bound_here {
                                if let Ok(Some(pool)) =
                                    state.store.get_profile_daily_pool(&prof.profile_id, &today)
                                {
                                    let sync_cmd =
                                        build_budget_pool_sync_cmd(&updated_policy, prof, &pool, now);
                                    let _ = cmd_tx.send(sync_cmd).await;
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(
                            machine_id = %effective_mid,
                            error = %e,
                            "Failed to process AccountInventory"
                        );
                    }
                }
                // Also evaluate optional auto-update now that OS/arch metadata are populated.
                maybe_spawn_auto_update_on_connect(&state, &effective_mid);
            }
            GuardAgentEvent::Heartbeat {
                machine_id,
                local_utc_epoch,
                active_revision_id,
                kid_statuses,
                os_family,
                arch,
            } => {
                let now = now_unix_epoch();
                {
                    let mut live = state.live_kid_statuses.write().await;
                    let changed = live.get(&machine_id) != Some(&kid_statuses);
                    live.insert(machine_id.clone(), kid_statuses);
                    if changed {
                        state.event_bus.publish(ServerEvent::KidTelemetryUpdated {
                            machine_id: machine_id.clone(),
                            updated_at: now,
                        });
                    }
                }
                let drift = now.abs_diff(local_utc_epoch);
                if drift > state.config.agent_defaults.max_clock_drift_secs {
                    let payload = json!({
                        "summary": format!("Clock drift tamper detected on '{}' ({}s skew)", machine_id, drift),
                        "server_utc_epoch": now,
                        "agent_utc_epoch": local_utc_epoch,
                        "drift_secs": drift,
                    });
                    let _ = state.emit_persisted_event(
                        DomainEventKind::TamperDetected,
                        &machine_id,
                        None,
                        Some(Severity::High),
                        Some("clock_drift_tamper"),
                        None,
                        now,
                        format!("Clock drift {}s detected", drift),
                        &payload,
                    );
                }

                // Always reply with ServerTimeSync so healthy agents receive a liveness frame
                // within their read-idle timeout window.
                let _ = cmd_tx
                    .send(GuardServerCommand::ServerTimeSync {
                        server_utc_epoch: now,
                    })
                    .await;

                let existing_ver = state
                    .store
                    .get_machine(&machine_id)
                    .ok()
                    .flatten()
                    .map(|m| m.agent_version)
                    .unwrap_or_else(|| "unknown".to_string());
                let rec = MachineRecord {
                    machine_id: machine_id.clone(),
                    group_id: inspected.group_id.clone(),
                    cert_sha256: accepted.peer_cert_sha256.clone(),
                    agent_version: existing_ver,
                    active_revision_id: active_revision_id.clone(),
                    last_seen_epoch: now,
                    online: true,
                    offline_alerted: false,
                    os_family: Some(os_family),
                    arch: (!arch.trim().is_empty()).then(|| arch.trim().to_string()),
                };
                let _ = state.store.upsert_machine(&rec);

                // Auto-disarm Dead-Man's Switch when the agent confirms it is running the staged revision.
                if let Some(ref active_rev) = active_revision_id {
                    if state.take_matching_pending_revision(&machine_id, active_rev) {
                        let _ = cmd_tx
                            .send(GuardServerCommand::AckPolicyRevision {
                                revision_id: active_rev.clone(),
                            })
                            .await;
                    }
                }
            }
            GuardAgentEvent::OutboxBatch { events } => {
                let machine_id = bound_machine_id
                    .clone()
                    .unwrap_or_else(|| key_rec.device_name.clone());
                let mut max_id: Option<i64> = None;
                for ev in events {
                    max_id = Some(max_id.map_or(ev.id, |m| m.max(ev.id)));
                    ingest_outbox_event(&state, &machine_id, &ev);
                }
                if let Some(up_to_id) = max_id {
                    let _ = cmd_tx
                        .send(GuardServerCommand::AckOutbox { up_to_id })
                        .await;
                }
            }
            GuardAgentEvent::CommandAck {
                command,
                ok,
                detail,
            } => {
                tracing::debug!(
                    machine = ?bound_machine_id,
                    command = %command,
                    ok = ok,
                    detail = %detail,
                    "Received GuardAgentEvent::CommandAck"
                );
                if matches!(
                    command.as_str(),
                    "agent_update_available" | "agent_update_chunk"
                ) {
                    if let Some(ref mid) = bound_machine_id {
                        let now = now_unix_epoch();
                        let stage = if !ok {
                            "failed"
                        } else if detail.to_ascii_lowercase().contains("restarting") {
                            "restarting"
                        } else {
                            "verifying"
                        };
                        let prev_ver = {
                            let statuses = state.agent_update_statuses.read().await;
                            statuses.get(mid).and_then(|s| s.version.clone())
                        };
                        let view = AgentUpdateStatusView {
                            machine_id: mid.clone(),
                            version: prev_ver.clone(),
                            stage: stage.to_string(),
                            ok,
                            detail: detail.clone(),
                            updated_at: now,
                        };
                        {
                            let mut statuses = state.agent_update_statuses.write().await;
                            statuses.insert(mid.clone(), view.clone());
                        }
                        state.event_bus.publish(ServerEvent::AgentUpdateStatus {
                            machine_id: view.machine_id,
                            version: view.version,
                            stage: view.stage,
                            ok: view.ok,
                            detail: view.detail,
                            updated_at: view.updated_at,
                        });
                        if !ok || stage == "restarting" {
                            let _ = state.record_audit(
                                "agent",
                                mid,
                                "agent_update_ack",
                                mid,
                                json!({
                                    "command": command,
                                    "ok": ok,
                                    "stage": stage,
                                    "version": prev_ver,
                                    "detail": detail,
                                }),
                            );
                        }
                    }
                }
            }
            GuardAgentEvent::UsageDeltaReport {
                machine_id,
                profile_id,
                os_user_id: _,
                local_date,
                delta_used_seconds,
                app_usage_deltas,
                report_id,
            } => {
                let now = now_unix_epoch();
                let effective_mid = if machine_id.trim().is_empty() {
                    bound_machine_id
                        .clone()
                        .unwrap_or_else(|| key_rec.device_name.clone())
                } else {
                    machine_id
                };
                if let Ok((policy, _)) = state.current_policy() {
                    if let Some(prof) = policy.profile(&profile_id) {
                        match state.store.apply_usage_delta(
                            prof,
                            &local_date,
                            &report_id,
                            delta_used_seconds,
                            &app_usage_deltas,
                            now,
                        ) {
                            Ok((pool, applied_newly)) => {
                                if applied_newly {
                                    state.event_bus.publish(ServerEvent::KidTelemetryUpdated {
                                        machine_id: effective_mid,
                                        updated_at: now,
                                    });
                                }
                                let sync_cmd =
                                    build_budget_pool_sync_cmd(&policy, prof, &pool, now);
                                // Fan out updated pool to all online agents so device-hopping sees the new total immediately.
                                let targets = crate::actions::resolve_profile_target_machines(
                                    &state,
                                    &profile_id,
                                )
                                .await;
                                if targets.is_empty() {
                                    let _ = cmd_tx.send(sync_cmd).await;
                                } else {
                                    let mut sent_to_sender = false;
                                    for tid in targets {
                                        if Some(tid.as_str()) == bound_machine_id.as_deref() {
                                            sent_to_sender = true;
                                        }
                                        let _ = state
                                            .agents
                                            .send_to_machine(&tid, sync_cmd.clone())
                                            .await;
                                    }
                                    if !sent_to_sender {
                                        let _ = cmd_tx.send(sync_cmd).await;
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    profile_id = %profile_id,
                                    error = %e,
                                    "Failed to apply cross-device UsageDeltaReport"
                                );
                            }
                        }
                    }
                }
            }
            GuardAgentEvent::LockdownResult { mut report } => {
                let now = now_unix_epoch();
                if report.machine_id.trim().is_empty() {
                    report.machine_id = bound_machine_id
                        .clone()
                        .unwrap_or_else(|| key_rec.device_name.clone());
                }
                {
                    let mut map = state.lockdown_statuses.write().await;
                    map.insert(report.machine_id.clone(), report.clone());
                }
                let _ = state.store.upsert_lockdown_status(&report, now);
                let _ = state.record_audit(
                    "agent",
                    &report.machine_id,
                    &format!("lockdown.{}_result", report.action.as_str()),
                    &report.machine_id,
                    json!({
                        "request_id": report.request_id,
                        "action": report.action.as_str(),
                        "ok": report.ok,
                        "compliant": report.compliant,
                        "summary": report.summary,
                        "kid_accounts": report.kid_accounts,
                    }),
                );
                state.event_bus.publish(ServerEvent::LockdownStatusUpdated {
                    machine_id: report.machine_id,
                    request_id: report.request_id,
                    action: report.action,
                    ok: report.ok,
                    compliant: report.compliant,
                    summary: report.summary,
                    executed_at_epoch: report.executed_at_epoch,
                });
            }
            GuardAgentEvent::RemoteSession { message } => {
                let viewer_opt = remote_viewer.read().await.clone();
                if let Some(viewer) = viewer_opt {
                    if let Ok(raw_frame) = WireFrame::control(&message) {
                        let _ = viewer.ctrl_tx.try_send(raw_frame);
                    }
                }
            }
        }
    }

    // Drop any attached browser remote viewer immediately on tunnel teardown.
    {
        let mut guard = remote_viewer.write().await;
        *guard = None;
    }
    session_cancel.cancel();
    drop(raw_tx);
    let _ = writer_task.await;

    if let Some(machine_id) = bound_machine_id {
        state
            .agents
            .unregister_if_same_cert(&machine_id, &accepted.peer_cert_sha256)
            .await;
        {
            let mut live = state.live_kid_statuses.write().await;
            live.remove(&machine_id);
        }
        let _ = state.store.set_machine_offline(&machine_id);
        let machine = state.store.get_machine(&machine_id).ok().flatten();
        state.event_bus.publish(ServerEvent::MachineStatusChanged {
            machine_id,
            online: false,
            agent_version: machine
                .as_ref()
                .map(|m| m.agent_version.clone())
                .unwrap_or_default(),
            active_revision_id: machine.and_then(|m| m.active_revision_id),
            last_seen_epoch: now_unix_epoch(),
        });
    }
}

fn ingest_outbox_event(state: &AppState, machine_id: &str, ev: &OutboxEvent) {
    let payload = &ev.payload_json;
    let profile_id = payload
        .get("profile_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let rule_id = payload
        .get("rule_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let alert_id = payload
        .get("alert_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    if ev.event_kind == "AlertSnapshot" {
        let aid = alert_id
            .clone()
            .unwrap_or_else(|| format!("snap-{}", Uuid::new_v4().simple()));
        let rid = rule_id
            .clone()
            .unwrap_or_else(|| "snapshot_rule".to_string());
        let width = payload.get("width").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let height = payload.get("height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        if let Some(b64) = payload.get("jpeg_base64").and_then(|v| v.as_str()) {
            match BASE64.decode(b64.trim()) {
                Ok(jpeg) => {
                    match state.store.store_snapshot_jpeg(
                        &aid,
                        machine_id,
                        profile_id.as_deref(),
                        &rid,
                        width,
                        height,
                        ev.created_at_epoch,
                        &jpeg,
                    ) {
                        Ok(rec) => {
                            state.event_bus.publish(ServerEvent::SnapshotStored {
                                alert_id: rec.alert_id,
                                machine_id: rec.machine_id,
                                profile_id: rec.profile_id,
                                rule_id: rec.rule_id,
                                width: rec.width,
                                height: rec.height,
                                created_at: rec.created_at,
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, alert_id = %aid, "Failed to store encrypted snapshot");
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, alert_id = %aid, "Invalid base64 in AlertSnapshot");
                }
            }
        }
        return;
    }

    let canonical_kind = DomainEventKind::from_outbox_kind(&ev.event_kind);
    let severity = payload
        .get("severity")
        .or_else(|| payload.get("effective_severity"))
        .and_then(|v| v.as_str())
        .map(str_to_severity)
        .unwrap_or_else(|| {
            canonical_kind
                .map(|k| k.default_severity())
                .unwrap_or(Severity::Low)
        });

    let base_summary = payload
        .get("summary")
        .or_else(|| payload.get("reason"))
        .or_else(|| payload.get("message"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{} on {}", ev.event_kind, machine_id));

    let summary = if matches!(
        ev.event_kind.as_str(),
        "AppBlocked" | "AppSoftWarn" | "InstallBlocked"
    ) {
        let app_label = payload
            .get("app_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                payload
                    .get("exe_path")
                    .or_else(|| payload.get("file_path"))
                    .and_then(|v| v.as_str())
                    .map(extract_basename)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        match app_label {
            Some(app) if !base_summary.to_ascii_lowercase().contains(&app.to_ascii_lowercase()) => {
                format!("{} — {}", app, base_summary)
            }
            _ => base_summary,
        }
    } else {
        base_summary
    };

    let persisted_res = if let Some(kind) = canonical_kind {
        state.emit_persisted_event(
            kind,
            machine_id,
            profile_id.as_deref(),
            Some(severity),
            rule_id.as_deref(),
            alert_id.as_deref(),
            ev.created_at_epoch,
            summary,
            payload,
        )
    } else {
        state
            .store
            .insert_alert_event(
                machine_id,
                profile_id.as_deref(),
                &ev.event_kind,
                severity,
                rule_id.as_deref(),
                alert_id.as_deref(),
                ev.created_at_epoch,
                payload,
            )
            .map(|id| {
                state.event_bus.publish(ServerEvent::AlertRaised {
                    id,
                    machine_id: machine_id.to_string(),
                    profile_id: profile_id.clone(),
                    event_kind: ev.event_kind.clone(),
                    severity,
                    rule_id: rule_id.clone(),
                    alert_id: alert_id.clone(),
                    summary,
                    created_at: ev.created_at_epoch,
                });
                id
            })
    };

    if persisted_res.is_ok()
        && (ev.event_kind == "AccountBound"
            || ev.event_kind == "UnassignedAccountDiscovered"
            || ev.event_kind == "UnassignedAccountDetected")
    {
        let sid = payload
            .get("sid")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let username = payload
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        state.event_bus.publish(ServerEvent::AccountDiscovered {
            machine_id: machine_id.to_string(),
            sid,
            username,
            profile_id,
        });
    }
}

/// Process an agent's `AccountInventory` report:
/// - Persists `(machine_id, os_user_id, username, display_name, is_admin)` into `discovered_accounts`.
/// - Unconditionally exempts Windows Administrators (`is_admin` / `S-1-5-32-544` / RID `-500` / SYSTEM).
/// - Auto-binds matching non-admin accounts by case-insensitive `auto_match_usernames` into `PolicyDocument`.
/// - Emits persisted `UnassignedAccountDetected` for newly discovered unrecognized standard accounts.
/// - Returns `Ok(Some((new_revision_id, updated_policy)))` when auto-binding modified `PolicyDocument`.
pub fn process_account_inventory(
    state: &AppState,
    machine_id: &str,
    accounts: &[ReportedAccount],
    now_epoch: u64,
    os_family: guard_policy::OsFamily,
) -> Result<Option<(String, PolicyDocument)>, ServerError> {
    let (mut policy, _) = state.current_policy()?;
    let mut policy_changed = false;
    let bound_at = format_utc_iso8601(now_epoch);

    for reported in accounts {
        let norm_sid = normalize_sid(&reported.os_user_id);
        if norm_sid.is_empty() {
            continue;
        }
        let discovered = reported.to_discovered_account(machine_id);
        let display_name = if reported.display_name.trim().is_empty() {
            reported.username.clone()
        } else {
            reported.display_name.clone()
        };

        // Skip built-in default Windows service/virtual accounts completely.
        if is_default_windows_system_or_builtin_account(&discovered).is_some() {
            continue;
        }

        // Safety Invariant: Administrators & root/system accounts are NEVER auto-bound.
        if is_exempt_admin_or_system(&discovered).is_some() {
            state.store.upsert_discovered_account(&DiscoveredAccountRecord {
                machine_id: machine_id.to_string(),
                os_user_id: norm_sid,
                username: reported.username.clone(),
                display_name,
                is_admin: true,
                group_sids: reported.group_sids.clone(),
                bound_profile_id: None,
                last_seen_epoch: now_epoch,
                os_family: Some(os_family),
            })?;
            continue;
        }

        // Respect manual parent overrides (`ExemptAdmin` / `Ignored`): keep row tracked without
        // auto-binding or emitting unassigned-account alerts. Keep `is_admin: false` because
        // `discovered_accounts.is_admin` strictly tracks OS-detected Administrators; manual
        // overrides live in `policy.account_overrides`.
        if find_account_override(&policy, machine_id, &norm_sid).is_some() {
            state.store.upsert_discovered_account(&DiscoveredAccountRecord {
                machine_id: machine_id.to_string(),
                os_user_id: norm_sid,
                username: reported.username.clone(),
                display_name,
                is_admin: false,
                group_sids: reported.group_sids.clone(),
                bound_profile_id: None,
                last_seen_epoch: now_epoch,
                os_family: Some(os_family),
            })?;
            continue;
        }

        let previously_known = state
            .store
            .get_discovered_account(machine_id, &norm_sid)?
            .is_some();

        match bind_discovered_account(&mut policy, &discovered, &bound_at) {
            Ok(BindOutcome::Ignored { .. }) => {
                continue;
            }
            Ok(BindOutcome::NewlyBound {
                profile_id,
                matched_username,
            }) => {
                policy_changed = true;
                state.store.upsert_discovered_account(&DiscoveredAccountRecord {
                    machine_id: machine_id.to_string(),
                    os_user_id: norm_sid.clone(),
                    username: reported.username.clone(),
                    display_name,
                    is_admin: false,
                    group_sids: reported.group_sids.clone(),
                    bound_profile_id: Some(profile_id.clone()),
                    last_seen_epoch: now_epoch,
                    os_family: Some(os_family),
                })?;
                state.event_bus.publish(ServerEvent::AccountDiscovered {
                    machine_id: machine_id.to_string(),
                    sid: norm_sid.clone(),
                    username: reported.username.clone(),
                    profile_id: Some(profile_id.clone()),
                });
                let _ = state.record_audit(
                    "system",
                    "TetherGuard Auto-Binder",
                    "auto_bind_account",
                    &format!("{}:{}", machine_id, norm_sid),
                    json!({
                        "username": reported.username,
                        "profile_id": profile_id,
                        "matched_username": matched_username,
                        "os_family": os_family.as_str(),
                    }),
                );
            }
            Ok(BindOutcome::AlreadyBound { profile_id }) => {
                state.store.upsert_discovered_account(&DiscoveredAccountRecord {
                    machine_id: machine_id.to_string(),
                    os_user_id: norm_sid,
                    username: reported.username.clone(),
                    display_name,
                    is_admin: false,
                    group_sids: reported.group_sids.clone(),
                    bound_profile_id: Some(profile_id),
                    last_seen_epoch: now_epoch,
                    os_family: Some(os_family),
                })?;
            }
            Ok(BindOutcome::Unassigned { mode }) => {
                state.store.upsert_discovered_account(&DiscoveredAccountRecord {
                    machine_id: machine_id.to_string(),
                    os_user_id: norm_sid.clone(),
                    username: reported.username.clone(),
                    display_name: display_name.clone(),
                    is_admin: false,
                    group_sids: reported.group_sids.clone(),
                    bound_profile_id: None,
                    last_seen_epoch: now_epoch,
                    os_family: Some(os_family),
                })?;
                if !previously_known {
                    let summary = format!(
                        "Unassigned standard account '{}' ({}) discovered on '{}'",
                        reported.username, norm_sid, machine_id
                    );
                    let _ = state.emit_persisted_event(
                        DomainEventKind::UnassignedAccountDetected,
                        machine_id,
                        None,
                        Some(Severity::Medium),
                        Some("unassigned_account"),
                        None,
                        now_epoch,
                        summary,
                        &json!({
                            "sid": norm_sid,
                            "username": reported.username,
                            "display_name": display_name,
                            "machine_id": machine_id,
                            "os_family": os_family.as_str(),
                            "mode": mode,
                        }),
                    );
                    state.event_bus.publish(ServerEvent::AccountDiscovered {
                        machine_id: machine_id.to_string(),
                        sid: norm_sid,
                        username: reported.username.clone(),
                        profile_id: None,
                    });
                }
            }
            Err(e) => {
                tracing::warn!(
                    machine_id = %machine_id,
                    sid = %norm_sid,
                    error = %e,
                    "Auto-binder refused to bind account"
                );
            }
        }
    }

    if policy_changed {
        let new_rev = format!("rev-{}", Uuid::new_v4().simple());
        state.store.save_policy(&policy, &new_rev, now_epoch)?;
        state.event_bus.publish(ServerEvent::PolicyUpdated {
            revision_id: new_rev.clone(),
            updated_by: "TetherGuard Auto-Binder".to_string(),
        });
        return Ok(Some((new_rev, policy)));
    }

    Ok(None)
}

fn format_utc_iso8601(epoch_secs: u64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(epoch_secs as i64) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        Err(_) => "1970-01-01T00:00:00Z".to_string(),
    }
}

/// Evaluate all machines once and raise `ClientOffline` alerts for any that exceed `offline_alert_grace_secs`.
pub fn check_offline_machines_once(state: &AppState, now_epoch: u64) -> Result<usize, ServerError> {
    let grace = state.config.agent_defaults.offline_alert_grace_secs;
    let machines = state.store.list_machines()?;
    let mut alerted = 0usize;
    for m in machines {
        if !m.offline_alerted && now_epoch.saturating_sub(m.last_seen_epoch) >= grace {
            state.store.mark_machine_offline_alerted(&m.machine_id)?;
            let summary = format!(
                "Agent '{}' has been offline for >= {}s",
                m.machine_id, grace
            );
            let payload = json!({
                "summary": summary,
                "last_seen_epoch": m.last_seen_epoch,
                "grace_secs": grace,
            });
            state.emit_persisted_event(
                DomainEventKind::ClientOffline,
                &m.machine_id,
                None,
                Some(Severity::High),
                Some("client_offline"),
                None,
                now_epoch,
                summary,
                &payload,
            )?;
            alerted += 1;
        }
    }
    Ok(alerted)
}

/// Periodic background watchdog that raises `ClientOffline` alerts when agents miss heartbeats.
pub async fn run_offline_watchdog(state: AppState, shutdown: CancellationToken) {
    let mut interval = tokio::time::interval(Duration::from_secs(15));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                if let Err(e) = check_offline_machines_once(&state, now_unix_epoch()) {
                    tracing::warn!(error = %e, "Offline watchdog sweep failed");
                }
            }
        }
    }
}

/// Broadcast a validated `PolicyDocument` (and current `DnsProxyConfig`) to all connected agents,
/// marking every recipient in `pending_revisions` so their Dead-Man's Switch is auto-disarmed on heartbeat.
pub async fn broadcast_policy_update(
    state: &AppState,
    revision_id: &str,
    policy: PolicyDocument,
    dns_config: Option<DnsProxyConfig>,
) -> Vec<String> {
    let online = state.agents.online_machine_ids().await;
    for mid in &online {
        state.mark_pending_revision(mid, revision_id);
    }
    state
        .agents
        .broadcast(GuardServerCommand::PolicyPush {
            revision_id: revision_id.to_string(),
            policy,
            dns_config,
        })
        .await
}

pub async fn broadcast_rules_update(state: &AppState, rules_toml: String) -> Vec<String> {
    state
        .agents
        .broadcast(GuardServerCommand::RulesPush { rules_toml })
        .await
}

pub async fn broadcast_offline_totp_secret(state: &AppState, secret_base32: String) -> Vec<String> {
    state
        .agents
        .broadcast(GuardServerCommand::SetOfflineTotpSecret { secret_base32 })
        .await
}

/// Default server-issued cross-device time lease window (10 minutes).
pub const POOL_LEASE_SECS: u64 = 600;

/// Format the current calendar date as `YYYY-MM-DD`.
pub fn current_local_date_str() -> String {
    let dt = time::OffsetDateTime::now_utc();
    format!("{:04}-{:02}-{:02}", dt.year(), dt.month() as u8, dt.day())
}

/// Format a UTC epoch timestamp as `YYYY-MM-DD`.
pub fn format_utc_date(epoch_secs: u64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(epoch_secs as i64) {
        Ok(dt) => format!("{:04}-{:02}-{:02}", dt.year(), dt.month() as u8, dt.day()),
        Err(_) => "1970-01-01".to_string(),
    }
}

/// Construct an authoritative `GuardServerCommand::BudgetPoolSync` from `ProfileDailyPool`.
pub fn build_budget_pool_sync_cmd(
    policy: &PolicyDocument,
    profile: &KidProfile,
    pool: &ProfileDailyPool,
    now_epoch: u64,
) -> GuardServerCommand {
    let date = LocalDate::parse(&pool.local_date)
        .unwrap_or_else(|_| LocalDate::parse(&format_utc_date(now_epoch)).expect("valid utc date"));
    let budget_state = pool.to_budget_state();
    let eval = evaluate_budget(&policy.defaults, profile, date, &budget_state);
    let remaining_secs = u64::from(eval.remaining_minutes).saturating_mul(60);
    let lease_seconds = remaining_secs.min(POOL_LEASE_SECS);
    GuardServerCommand::BudgetPoolSync {
        profile_id: pool.profile_id.clone(),
        local_date: pool.local_date.clone(),
        pooled_used_seconds: pool.used_seconds,
        banked_minutes: pool.banked_minutes,
        chore_bonus_minutes: pool.chore_bonus_minutes,
        parent_bonus_minutes: pool.parent_bonus_minutes,
        lease_seconds,
        lease_expires_at_epoch: now_epoch.saturating_add(POOL_LEASE_SECS),
        pooled_app_used_seconds: pool.app_used_seconds.clone(),
    }
}

/// Credit bonus or chore minutes **once** to the server-authoritative cross-device pool and
/// broadcast `BudgetPoolSync` to all online machines associated with `profile_id`.
pub async fn credit_and_sync_pool_bonus(
    state: &AppState,
    profile_id: &str,
    minutes: u32,
    is_chore: bool,
    machine_id: Option<&str>,
) -> Vec<String> {
    let now = now_unix_epoch();
    let today = current_local_date_str();
    if let Ok((policy, _)) = state.current_policy() {
        if let Some(prof) = policy.profile(profile_id) {
            if let Ok(pool) =
                state
                    .store
                    .add_profile_bonus_minutes(prof, &today, minutes, is_chore, now)
            {
                let sync_cmd = build_budget_pool_sync_cmd(&policy, prof, &pool, now);
                let mut targets =
                    crate::actions::resolve_profile_target_machines(state, profile_id).await;
                if let Some(mid) = machine_id.map(str::trim).filter(|s| !s.is_empty()) {
                    if !targets.iter().any(|t| t == mid) {
                        targets.push(mid.to_string());
                    }
                }
                let mut delivered = Vec::new();
                if targets.is_empty() {
                    delivered = state.agents.broadcast(sync_cmd).await;
                } else {
                    for tid in targets {
                        if state.agents.send_to_machine(&tid, sync_cmd.clone()).await {
                            delivered.push(tid);
                        }
                    }
                }
                state.event_bus.publish(ServerEvent::KidTelemetryUpdated {
                    machine_id: machine_id.unwrap_or("server-pool").to_string(),
                    updated_at: now,
                });
                return delivered;
            }
        }
    }
    send_bonus_minutes(state, profile_id, minutes, machine_id).await
}

pub async fn send_bonus_minutes(
    state: &AppState,
    profile_id: &str,
    minutes: u32,
    machine_id: Option<&str>,
) -> Vec<String> {
    let cmd = GuardServerCommand::GrantBonusMinutes {
        profile_id: profile_id.to_string(),
        minutes,
    };
    if let Some(mid) = machine_id {
        if state.agents.send_to_machine(mid, cmd).await {
            vec![mid.to_string()]
        } else {
            Vec::new()
        }
    } else {
        state.agents.broadcast(cmd).await
    }
}

pub async fn send_homework_toggle(
    state: &AppState,
    profile_id: &str,
    enabled: bool,
    machine_id: Option<&str>,
) -> Vec<String> {
    let cmd = GuardServerCommand::ToggleHomeworkMode {
        profile_id: profile_id.to_string(),
        enabled,
    };
    if let Some(mid) = machine_id {
        if state.agents.send_to_machine(mid, cmd).await {
            vec![mid.to_string()]
        } else {
            Vec::new()
        }
    } else {
        state.agents.broadcast(cmd).await
    }
}

/// Sign an Ed25519 `SignedAllowInstallsToken` and immediately push it to `machine_id` (if connected).
#[allow(clippy::too_many_arguments)]
pub async fn issue_and_push_allow_installs_token(
    state: &AppState,
    profile_id: &str,
    machine_id: &str,
    issued_by: &str,
    duration_minutes: u64,
    reason: &str,
    allowed_sha256: Option<String>,
) -> Result<(SignedAllowInstallsToken, bool), ServerError> {
    let now = now_unix_epoch();
    let claims = AllowInstallsClaims {
        token_id: format!("allow-{}", Uuid::new_v4().simple()),
        profile_id: profile_id.to_string(),
        machine_id: machine_id.to_string(),
        issued_by: issued_by.to_string(),
        issued_at_epoch: now,
        expires_at_epoch: now.saturating_add(duration_minutes.clamp(1, 1440) * 60),
        reason: reason.trim().to_string(),
        allowed_sha256: allowed_sha256
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    };
    let signed = SignedAllowInstallsToken::sign(&claims, &state.signing_key)?;
    let delivered = state
        .agents
        .send_to_machine(
            machine_id,
            GuardServerCommand::PushAllowInstallsToken {
                token: signed.clone(),
            },
        )
        .await;
    Ok((signed, delivered))
}

pub async fn send_lock_session(
    state: &AppState,
    profile_id: &str,
    reason: &str,
    machine_id: Option<&str>,
) -> Vec<String> {
    send_profile_command(
        state,
        GuardServerCommand::LockSession {
            profile_id: profile_id.to_string(),
            reason: reason.to_string(),
        },
        machine_id,
    )
    .await
}

pub async fn send_toggle_trust_mode(
    state: &AppState,
    profile_id: &str,
    enabled: bool,
    machine_id: Option<&str>,
) -> Vec<String> {
    send_profile_command(
        state,
        GuardServerCommand::ToggleTrustMode {
            profile_id: profile_id.to_string(),
            enabled,
        },
        machine_id,
    )
    .await
}

pub async fn send_toggle_holiday_mode(
    state: &AppState,
    profile_id: &str,
    enabled: bool,
    machine_id: Option<&str>,
) -> Vec<String> {
    send_profile_command(
        state,
        GuardServerCommand::ToggleHolidayMode {
            profile_id: profile_id.to_string(),
            enabled,
        },
        machine_id,
    )
    .await
}

pub async fn send_request_snapshot(
    state: &AppState,
    profile_id: &str,
    reason: &str,
    machine_id: Option<&str>,
) -> Vec<String> {
    send_profile_command(
        state,
        GuardServerCommand::RequestSnapshot {
            profile_id: profile_id.to_string(),
            reason: reason.to_string(),
        },
        machine_id,
    )
    .await
}

pub async fn send_hardware_controls(
    state: &AppState,
    profile_id: &str,
    controls: HardwareControlsConfig,
    machine_id: Option<&str>,
) -> Vec<String> {
    send_profile_command(
        state,
        GuardServerCommand::UpdateHardwareControls {
            profile_id: profile_id.to_string(),
            controls,
        },
        machine_id,
    )
    .await
}

fn normalize_arch_token(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "amd64" | "x86_64" => "x86_64".to_string(),
        "arm64" | "aarch64" => "aarch64".to_string(),
        other => other.to_string(),
    }
}

fn parse_semver_parts(raw: &str) -> (Vec<u64>, bool) {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, is_prerelease) = match without_build.split_once('-') {
        Some((c, _)) => (c, true),
        None => (without_build, false),
    };
    let parts = core
        .split('.')
        .map(|p| p.trim().parse::<u64>().unwrap_or(0))
        .collect();
    (parts, is_prerelease)
}

/// Compare two semver strings (`"1.2.0"` > `"1.1.0"`, `"1.2.0-rc1"` < `"1.2.0"`).
pub fn compare_semver_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (pa, pre_a) = parse_semver_parts(a);
    let (pb, pre_b) = parse_semver_parts(b);
    let max_len = pa.len().max(pb.len());
    for i in 0..max_len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    match (pre_a, pre_b) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => std::cmp::Ordering::Equal,
    }
}

/// Map a machine's reported `(os_family, arch)` to its canonical agent template target ID.
pub fn target_id_for_machine(
    os_family: Option<guard_policy::OsFamily>,
    arch: Option<&str>,
) -> Option<&'static str> {
    let os = os_family?;
    let norm_arch = arch
        .map(normalize_arch_token)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| match os {
            guard_policy::OsFamily::MacOs => "aarch64".to_string(),
            _ => "x86_64".to_string(),
        });
    match (os, norm_arch.as_str()) {
        (guard_policy::OsFamily::Windows, "x86_64") => Some("windows-x64"),
        (guard_policy::OsFamily::Windows, "aarch64") => Some("windows-arm64"),
        (guard_policy::OsFamily::Linux, "x86_64") => Some("linux-x64"),
        (guard_policy::OsFamily::Linux, "aarch64") => Some("linux-arm64"),
        (guard_policy::OsFamily::MacOs, "aarch64") => Some("macos-arm64"),
        (guard_policy::OsFamily::MacOs, "x86_64") => Some("macos-x64"),
        _ => None,
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct BundledPushSkip {
    pub machine_id: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub enum BundledPushOutcome {
    Pushed {
        machine_id: String,
        target: String,
        version: String,
    },
    Skipped(BundledPushSkip),
}

/// Sign the server's embedded/drop-in `guard-agent` template matching `machine_id`'s OS & arch
/// and stream it over the active mTLS tunnel.
pub async fn push_bundled_update_to_machine(
    state: &AppState,
    machine_id: &str,
    force: bool,
) -> Result<BundledPushOutcome, ServerError> {
    let server_version = env!("CARGO_PKG_VERSION");
    let Some(machine) = state.store.get_machine(machine_id)? else {
        return Ok(BundledPushOutcome::Skipped(BundledPushSkip {
            machine_id: machine_id.to_string(),
            reason: "Machine not found".to_string(),
        }));
    };
    let online = state
        .agents
        .online_machine_ids()
        .await
        .iter()
        .any(|id| id == machine_id);
    if !online {
        return Ok(BundledPushOutcome::Skipped(BundledPushSkip {
            machine_id: machine_id.to_string(),
            reason: "Agent is offline".to_string(),
        }));
    }
    if !force
        && compare_semver_versions(server_version, &machine.agent_version)
            != std::cmp::Ordering::Greater
    {
        return Ok(BundledPushOutcome::Skipped(BundledPushSkip {
            machine_id: machine_id.to_string(),
            reason: format!(
                "Already at v{} (server bundled version is v{})",
                machine.agent_version, server_version
            ),
        }));
    }
    let Some(target_id) = target_id_for_machine(machine.os_family, machine.arch.as_deref()) else {
        return Ok(BundledPushOutcome::Skipped(BundledPushSkip {
            machine_id: machine_id.to_string(),
            reason: "Agent OS/architecture not yet reported".to_string(),
        }));
    };
    let (_, bytes) = match crate::templates::load_agent_template(target_id, Some(&state.data_dir)) {
        Ok(pair) => pair,
        Err(e) => {
            return Ok(BundledPushOutcome::Skipped(BundledPushSkip {
                machine_id: machine_id.to_string(),
                reason: format!("No bundled template for '{}': {}", target_id, e),
            }));
        }
    };
    let (canonical_target, os_family, arch) = parse_update_target(target_id).ok_or_else(|| {
        ServerError::Internal(format!("Unsupported canonical target '{}'", target_id))
    })?;
    let now = now_unix_epoch();
    let manifest = AgentUpdateManifest {
        version: server_version.to_string(),
        target: canonical_target.to_string(),
        os_family,
        arch: arch.to_string(),
        sha256_hex: tether_core::sha256_hex(&bytes),
        size_bytes: bytes.len() as u64,
        download_path: format!(
            "/api/v1/updates/{}/binary?target={}",
            server_version, canonical_target
        ),
        released_at_epoch: now,
        expires_at_epoch: Some(now.saturating_add(7 * 24 * 3600)),
        release_notes: format!("Bundled guard-server v{} agent release", server_version),
    };
    let signed = SignedAgentUpdate::sign(&manifest, &state.signing_key)?;
    let _ = state.store.save_agent_update(&manifest, &signed, &bytes);

    let pushing_view = AgentUpdateStatusView {
        machine_id: machine_id.to_string(),
        version: Some(server_version.to_string()),
        stage: "pushing".to_string(),
        ok: true,
        detail: format!(
            "Streaming signed v{} ({}, {} bytes) over mTLS...",
            server_version,
            canonical_target,
            bytes.len()
        ),
        updated_at: now,
    };
    {
        let mut statuses = state.agent_update_statuses.write().await;
        statuses.insert(machine_id.to_string(), pushing_view.clone());
    }
    state.event_bus.publish(ServerEvent::AgentUpdateStatus {
        machine_id: pushing_view.machine_id,
        version: pushing_view.version,
        stage: pushing_view.stage,
        ok: pushing_view.ok,
        detail: pushing_view.detail,
        updated_at: pushing_view.updated_at,
    });

    let delivered = push_signed_agent_update(
        state,
        signed,
        Some(bytes),
        Some(machine_id),
        Some(os_family),
        Some(arch),
    )
    .await;
    if delivered.is_empty() {
        return Ok(BundledPushOutcome::Skipped(BundledPushSkip {
            machine_id: machine_id.to_string(),
            reason: "Agent disconnected while streaming update".to_string(),
        }));
    }
    Ok(BundledPushOutcome::Pushed {
        machine_id: machine_id.to_string(),
        target: canonical_target.to_string(),
        version: server_version.to_string(),
    })
}

const AUTO_UPDATE_COOLDOWN_SECS: u64 = 300;

/// If the optional `auto_update_on_connect` setting is enabled and `machine_id` is running an
/// older version than `guard-server` with a matching bundled template, push the signed update
/// after a short settle delay (rate-limited per machine/version to prevent retry loops).
pub fn maybe_spawn_auto_update_on_connect(state: &AppState, machine_id: &str) {
    if !state.store.load_auto_update_on_connect().unwrap_or(false) {
        return;
    }
    let server_version = env!("CARGO_PKG_VERSION");
    let Ok(Some(machine)) = state.store.get_machine(machine_id) else {
        return;
    };
    if machine.os_family.is_none() {
        return;
    }
    if compare_semver_versions(server_version, &machine.agent_version)
        != std::cmp::Ordering::Greater
    {
        return;
    }
    let now = now_unix_epoch();
    {
        let Ok(mut cd) = state.auto_update_cooldowns.lock() else {
            return;
        };
        if let Some((last_ver, last_ts)) = cd.get(machine_id) {
            if last_ver == server_version && now.saturating_sub(*last_ts) < AUTO_UPDATE_COOLDOWN_SECS
            {
                return;
            }
        }
        cd.insert(machine_id.to_string(), (server_version.to_string(), now));
    }

    let st = state.clone();
    let mid = machine_id.to_string();
    tokio::spawn(async move {
        // Allow Hello/TOFU signing pubkey/PolicyPush frames to settle on the agent first.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        match push_bundled_update_to_machine(&st, &mid, false).await {
            Ok(BundledPushOutcome::Pushed {
                machine_id,
                target,
                version,
            }) => {
                let _ = st.record_audit(
                    "system",
                    "Auto-Update",
                    "auto_update_agent_on_connect",
                    &machine_id,
                    json!({ "version": version, "target": target }),
                );
            }
            Ok(BundledPushOutcome::Skipped(skip)) => {
                tracing::debug!(
                    machine_id = %skip.machine_id,
                    reason = %skip.reason,
                    "Skipped auto-update on connect"
                );
            }
            Err(e) => {
                tracing::warn!(machine_id = %mid, error = %e, "Auto-update on connect failed");
            }
        }
    });
}

/// Threshold above which signed agent updates are streamed in 512 KiB `AgentUpdateChunk` frames
/// so multi-megabyte release binaries always fit safely within `MAX_FRAME_BYTES` (4 MiB).
const INLINE_UPDATE_MAX_BYTES: usize = 1024 * 1024;
const UPDATE_CHUNK_BYTES: usize = 512 * 1024;

pub async fn push_signed_agent_update(
    state: &AppState,
    update: SignedAgentUpdate,
    payload_bytes: Option<Vec<u8>>,
    machine_id: Option<&str>,
    target_os: Option<guard_policy::OsFamily>,
    target_arch: Option<&str>,
) -> Vec<String> {
    let targets: Vec<String> = if let Some(mid) = machine_id.map(str::trim).filter(|s| !s.is_empty()) {
        vec![mid.to_string()]
    } else {
        let online = state.agents.online_machine_ids().await;
        let req_arch = target_arch
            .map(normalize_arch_token)
            .filter(|s| !s.is_empty());
        let mut matched = Vec::new();
        for mid in online {
            if let Ok(Some(machine)) = state.store.get_machine(&mid) {
                if let (Some(req_os), Some(m_os)) = (target_os, machine.os_family) {
                    if m_os != req_os {
                        continue;
                    }
                }
                if let (Some(ref want_arch), Some(ref m_arch)) = (&req_arch, &machine.arch) {
                    let norm_m_arch = normalize_arch_token(m_arch);
                    if !norm_m_arch.is_empty() && norm_m_arch != *want_arch {
                        continue;
                    }
                }
            }
            matched.push(mid);
        }
        matched
    };

    let mut delivered = Vec::new();
    match payload_bytes {
        Some(bytes) if bytes.len() > INLINE_UPDATE_MAX_BYTES => {
            let version = serde_json::from_str::<guard_policy::AgentUpdateManifest>(&update.manifest_json)
                .map(|m| m.version)
                .unwrap_or_default();
            for mid in targets {
                if !state
                    .agents
                    .send_to_machine(
                        &mid,
                        GuardServerCommand::AgentUpdateAvailable {
                            update: update.clone(),
                            payload_base64: None,
                        },
                    )
                    .await
                {
                    continue;
                }
                let mut offset = 0usize;
                let mut ok = true;
                while offset < bytes.len() {
                    let end = (offset + UPDATE_CHUNK_BYTES).min(bytes.len());
                    let eof = end == bytes.len();
                    let chunk_cmd = GuardServerCommand::AgentUpdateChunk {
                        version: version.clone(),
                        offset: offset as u64,
                        data_base64: BASE64.encode(&bytes[offset..end]),
                        eof,
                    };
                    if !state.agents.send_to_machine(&mid, chunk_cmd).await {
                        ok = false;
                        break;
                    }
                    offset = end;
                }
                if ok {
                    delivered.push(mid);
                }
            }
        }
        other => {
            let payload_base64 = other.map(|b| BASE64.encode(&b));
            for mid in targets {
                if state
                    .agents
                    .send_to_machine(
                        &mid,
                        GuardServerCommand::AgentUpdateAvailable {
                            update: update.clone(),
                            payload_base64: payload_base64.clone(),
                        },
                    )
                    .await
                {
                    delivered.push(mid);
                }
            }
        }
    }
    delivered
}

async fn send_profile_command(
    state: &AppState,
    cmd: GuardServerCommand,
    machine_id: Option<&str>,
) -> Vec<String> {
    if let Some(mid) = machine_id {
        if state.agents.send_to_machine(mid, cmd).await {
            vec![mid.to_string()]
        } else {
            Vec::new()
        }
    } else {
        state.agents.broadcast(cmd).await
    }
}
