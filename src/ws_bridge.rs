use crate::agent_listener::ActiveSessions;
use crate::audit::AuditLog;
use crate::auth::{is_same_origin, AuthedUser, AuthManager};
use futures_util::{SinkExt, StreamExt};
use tether_core::{FrameType, ServerMessage, WireFrame};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

/// Upgrade an incoming authenticated browser WebSocket connection to `/ws/agent/{client_key_id}`
/// (over either TLS or plain TCP) and bridge Remote Desktop, File Transfer, and PTY Terminal frames
/// with CSWSH origin validation, Key Group ACL checks, live session-revocation teardown, and audit logging.
pub async fn handle_ws_upgrade<S>(
    stream: S,
    peer_ip: String,
    idle_timeout_mins: u64,
    sessions: Arc<ActiveSessions>,
    auth: Arc<AuthManager>,
    audit: Arc<AuditLog>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut target_key_id: Option<String> = None;
    let mut authed_user: Option<AuthedUser> = None;
    let mut session_revoked_rx: Option<watch::Receiver<bool>> = None;
    let mut origin_rejected = false;
    let mut rbac_rejected = false;
    let auth_ref = Arc::clone(&auth);

    let ws_stream = match tokio_tungstenite::accept_hdr_async(
        stream,
        |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            let origin_hdr = req.headers().get("origin").and_then(|v| v.to_str().ok());
            let host_hdr = req.headers().get("host").and_then(|v| v.to_str().ok());
            let sfs_hdr = req
                .headers()
                .get("sec-fetch-site")
                .and_then(|v| v.to_str().ok());
            if !is_same_origin(origin_hdr, host_hdr, sfs_hdr) {
                origin_rejected = true;
                let mut err_resp = ErrorResponse::new(Some("Cross-origin WebSocket rejected".into()));
                *err_resp.status_mut() = StatusCode::FORBIDDEN;
                return Err(err_resp);
            }

            let cookie_hdr = req
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok());
            match auth_ref.validate_cookie_header_with_watch(cookie_hdr, idle_timeout_mins) {
                Some((user, rx)) => {
                    if !user.can_operate() {
                        rbac_rejected = true;
                        let mut err_resp = ErrorResponse::new(Some(
                            "Viewer role cannot open remote control sessions".into(),
                        ));
                        *err_resp.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err_resp);
                    }
                    authed_user = Some(user);
                    session_revoked_rx = Some(rx);
                }
                None => {
                    let mut err_resp = ErrorResponse::new(Some("Authentication required".into()));
                    *err_resp.status_mut() = StatusCode::UNAUTHORIZED;
                    return Err(err_resp);
                }
            }

            let path = req.uri().path();
            if let Some(key_id) = path.strip_prefix("/ws/agent/") {
                let clean = key_id.trim();
                if !clean.is_empty()
                    && clean.len() <= 64
                    && clean
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    target_key_id = Some(clean.to_string());
                }
            }
            Ok(resp)
        },
    )
    .await
    {
        Ok(ws) => ws,
        Err(e) => {
            if origin_rejected {
                audit.record(
                    "anonymous",
                    &peer_ip,
                    "ws.origin_blocked",
                    "/ws/agent",
                    "denied",
                    "Rejected cross-origin WebSocket upgrade (CSWSH protection)",
                );
            } else if rbac_rejected {
                audit.record(
                    "viewer",
                    &peer_ip,
                    "ws.rbac_denied",
                    "/ws/agent",
                    "denied",
                    "Viewer role blocked from remote control WebSocket",
                );
            } else if authed_user.is_none() {
                audit.record(
                    "anonymous",
                    &peer_ip,
                    "ws.unauthorized",
                    "/ws/agent",
                    "denied",
                    "Rejected unauthenticated WebSocket upgrade",
                );
            } else {
                eprintln!("[WS] Handshake failed: {}", e);
            }
            return;
        }
    };

    let user = match authed_user {
        Some(u) => u,
        None => return,
    };
    let actor = user.username.clone();
    let mut revoked_rx = session_revoked_rx.unwrap_or_else(|| {
        let (_tx, rx) = watch::channel(false);
        rx
    });
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let key_id = match target_key_id {
        Some(id) => id,
        None => {
            let _ = ws_tx
                .send(Message::Text(
                    serde_json::json!({
                        "type": "error",
                        "message": "Invalid WebSocket agent path; expected /ws/agent/<client_key_id>"
                    })
                    .to_string()
                    .into(),
                ))
                .await;
            let _ = ws_tx.close().await;
            return;
        }
    };

    let mut attachment = match sessions.attach_viewer(&key_id) {
        Some(a) => a,
        None => {
            let _ = ws_tx
                .send(Message::Text(
                    serde_json::json!({
                        "type": "error",
                        "message": format!("Client key '{}' is offline or not connected", key_id)
                    })
                    .to_string()
                    .into(),
                ))
                .await;
            let _ = ws_tx.close().await;
            return;
        }
    };

    if !user.can_access_group(&attachment.group_id) {
        audit.record(
            &actor,
            &peer_ip,
            "ws.rbac_denied",
            &attachment.device_name,
            "denied",
            &format!(
                "User '{}' (role={}) is not scoped to group '{}'",
                actor,
                user.role.as_str(),
                attachment.group_id
            ),
        );
        let _ = ws_tx
            .send(Message::Text(
                serde_json::json!({
                    "type": "error",
                    "message": format!(
                        "Access denied: your account is not authorized for Key Group '{}'",
                        attachment.group_name
                    )
                })
                .to_string()
                .into(),
            ))
            .await;
        let _ = ws_tx.close().await;
        return;
    }

    audit.record(
        &actor,
        &peer_ip,
        "session.connected",
        &attachment.device_name,
        "ok",
        &format!("key={} group={}", attachment.client_key_id, attachment.group_name),
    );

    // Inform browser viewer of device identity, OS, stamped desktop codec, and active Key Group ACLs.
    let ready_json = serde_json::json!({
        "type": "session_ready",
        "client_key_id": attachment.client_key_id,
        "device_name": attachment.device_name,
        "os": attachment.os,
        "group_id": attachment.group_id,
        "group_name": attachment.group_name,
        "desktop_codec": attachment.desktop_codec,
        "permissions": attachment.permissions,
    })
    .to_string();
    if ws_tx.send(Message::Text(ready_json.into())).await.is_err() {
        return;
    }

    let perms = attachment.permissions.clone();
    let group_name = attachment.group_name.clone();
    let device_name = attachment.device_name.clone();
    let to_agent_tx = attachment.to_agent_tx.clone();

    let mut active_desktop_sessions: HashSet<u32> = HashSet::new();
    let mut active_term_sessions: HashSet<u32> = HashSet::new();
    let mut active_transfers: HashSet<u32> = HashSet::new();

    loop {
        tokio::select! {
            biased;
            // Immediately drop live remote control WebSockets when the user signs out or revokes this session.
            changed = revoked_rx.changed() => {
                if changed.is_err() || *revoked_rx.borrow() {
                    let _ = ws_tx.send(Message::Text(
                        serde_json::json!({
                            "type": "error",
                            "message": "Session signed out or revoked"
                        }).to_string().into()
                    )).await;
                    let _ = ws_tx.close().await;
                    break;
                }
            }
            // Browser -> Agent (prioritized so mouse/keyboard input is never starved by inbound video)
            maybe_ws = ws_rx.next() => {
                match maybe_ws {
                    Some(Ok(Message::Text(text))) => {
                        let msg: ServerMessage = match serde_json::from_str(&text) {
                            Ok(m) => m,
                            Err(e) => {
                                let _ = ws_tx.send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "message": format!("Invalid command JSON: {}", e)
                                    }).to_string().into()
                                )).await;
                                continue;
                            }
                        };

                        // Block browser WebSockets from injecting server-only control frames.
                        if matches!(
                            msg,
                            ServerMessage::Welcome { .. }
                                | ServerMessage::Revoked { .. }
                                | ServerMessage::HeartbeatAck { .. }
                                | ServerMessage::ThumbnailConfig { .. }
                                | ServerMessage::SetPersistence { .. }
                                | ServerMessage::RunScript { .. }
                                | ServerMessage::AgentUpdateStart { .. }
                        ) {
                            let _ = ws_tx
                                .send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "message": "Server-managed control message is not permitted over WebSocket"
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            continue;
                        }

                        if let Some(required_perm) = required_permission_for(&msg) {
                            if !perms.iter().any(|p| p == required_perm) {
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.acl_denied",
                                    &device_name,
                                    "denied",
                                    &format!("permission={} group={}", required_perm, group_name),
                                );
                                let _ = ws_tx.send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "message": format!(
                                            "Permission '{}' is not granted for Key Group '{}'",
                                            required_perm, group_name
                                        )
                                    }).to_string().into()
                                )).await;
                                continue;
                            }
                        }

                        // Track opened resources & write audit trail for sensitive remote actions.
                        match &msg {
                            ServerMessage::DesktopStart { session_id, codec, .. } => {
                                active_desktop_sessions.insert(*session_id);
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.desktop_start",
                                    &device_name,
                                    "ok",
                                    &format!("session={} codec={}", session_id, codec.as_str()),
                                );
                            }
                            ServerMessage::DesktopStop { session_id } => {
                                active_desktop_sessions.remove(session_id);
                            }
                            ServerMessage::TermOpen { session_id, shell, .. } => {
                                active_term_sessions.insert(*session_id);
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.term_open",
                                    &device_name,
                                    "ok",
                                    &format!("session={} shell={}", session_id, shell.as_deref().unwrap_or("default")),
                                );
                            }
                            ServerMessage::TermClose { session_id } => {
                                active_term_sessions.remove(session_id);
                            }
                            ServerMessage::FsDownloadStart { transfer_id, path } => {
                                active_transfers.insert(*transfer_id);
                                audit.record(&actor, &peer_ip, "session.file_download", &device_name, "ok", path);
                            }
                            ServerMessage::FsUploadStart { transfer_id, dir, filename, .. } => {
                                active_transfers.insert(*transfer_id);
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.file_upload",
                                    &device_name,
                                    "ok",
                                    &format!("{}/{}", dir, filename),
                                );
                            }
                            ServerMessage::FsDelete { path, .. } => {
                                audit.record(&actor, &peer_ip, "session.file_delete", &device_name, "ok", path);
                            }
                            ServerMessage::FsRename { from, to, .. } => {
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.file_rename",
                                    &device_name,
                                    "ok",
                                    &format!("{} -> {}", from, to),
                                );
                            }
                            ServerMessage::FsMkdir { path, .. } => {
                                audit.record(&actor, &peer_ip, "session.file_mkdir", &device_name, "ok", path);
                            }
                            ServerMessage::FsTransferCancel { transfer_id } => {
                                active_transfers.remove(transfer_id);
                            }
                            ServerMessage::ProcKill { pid, .. } => {
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.proc_kill",
                                    &device_name,
                                    "ok",
                                    &format!("pid={}", pid),
                                );
                            }
                            ServerMessage::SvcAction { name, action, .. } => {
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.svc_action",
                                    &device_name,
                                    "ok",
                                    &format!("{} {}", action.as_str(), name),
                                );
                            }
                            ServerMessage::PowerAction { action, .. } => {
                                audit.record(
                                    &actor,
                                    &peer_ip,
                                    "session.power_action",
                                    &device_name,
                                    "ok",
                                    action.as_str(),
                                );
                            }
                            _ => {}
                        }

                        if let Ok(wire) = WireFrame::control(&msg) {
                            if to_agent_tx.send(wire).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        let frame = match WireFrame::from_ws_binary(&bin) {
                            Ok(f) => f,
                            Err(_) => continue,
                        };
                        let perm_needed = match frame.frame_type {
                            FrameType::TerminalData => Some("terminal"),
                            FrameType::FileChunk => Some("files"),
                            _ => None,
                        };
                        if let Some(req_p) = perm_needed {
                            if !perms.iter().any(|p| p == req_p) {
                                continue;
                            }
                        }
                        if matches!(frame.frame_type, FrameType::TerminalData | FrameType::FileChunk) {
                            if to_agent_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_tx.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            // Agent -> Browser (High-priority Control / Terminal / File Transfer)
            maybe_ctrl = attachment.from_agent_ctrl_rx.recv() => {
                match maybe_ctrl {
                    Some(frame) => {
                        let send_res = match frame.frame_type {
                            FrameType::ControlJson => {
                                let text = String::from_utf8_lossy(&frame.payload).into_owned();
                                ws_tx.send(Message::Text(text.into())).await
                            }
                            FrameType::DesktopFrame | FrameType::TerminalData | FrameType::FileChunk => {
                                ws_tx.send(Message::Binary(frame.to_ws_binary().into())).await
                            }
                            FrameType::Thumbnail | FrameType::UpdateChunk => Ok(()),
                        };
                        if send_res.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws_tx.send(Message::Text(
                            serde_json::json!({
                                "type": "agent_disconnected",
                                "message": "Agent disconnected or session was replaced/revoked"
                            }).to_string().into()
                        )).await;
                        break;
                    }
                }
            }
            // Agent -> Browser (Low-latency Desktop Video channel)
            maybe_video = attachment.from_agent_video_rx.recv() => {
                match maybe_video {
                    Some(frame) => {
                        if ws_tx.send(Message::Binary(frame.to_ws_binary().into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }

    // Automatic cleanup on browser disconnect so client stops screen capture, closes PTY, and cancels transfers.
    for sid in active_desktop_sessions {
        if let Ok(f) = WireFrame::control(&ServerMessage::DesktopStop { session_id: sid }) {
            let _ = to_agent_tx.try_send(f);
        }
    }
    for sid in active_term_sessions {
        if let Ok(f) = WireFrame::control(&ServerMessage::TermClose { session_id: sid }) {
            let _ = to_agent_tx.try_send(f);
        }
    }
    for tid in active_transfers {
        if let Ok(f) = WireFrame::control(&ServerMessage::FsTransferCancel { transfer_id: tid }) {
            let _ = to_agent_tx.try_send(f);
        }
    }
}

fn required_permission_for(msg: &ServerMessage) -> Option<&'static str> {
    match msg {
        ServerMessage::DesktopStart { .. }
        | ServerMessage::DesktopUpdate { .. }
        | ServerMessage::DesktopRequestKeyframe { .. }
        | ServerMessage::DesktopStop { .. }
        | ServerMessage::DesktopListMonitors { .. }
        | ServerMessage::ClipboardGet { .. }
        | ServerMessage::ClipboardSet { .. }
        | ServerMessage::InputEvent { .. } => Some("desktop"),
        ServerMessage::FsListDrives { .. }
        | ServerMessage::FsListDir { .. }
        | ServerMessage::FsMkdir { .. }
        | ServerMessage::FsRename { .. }
        | ServerMessage::FsDelete { .. }
        | ServerMessage::FsDownloadStart { .. }
        | ServerMessage::FsUploadStart { .. }
        | ServerMessage::FsTransferCancel { .. } => Some("files"),
        ServerMessage::TermOpen { .. }
        | ServerMessage::TermResize { .. }
        | ServerMessage::TermClose { .. }
        | ServerMessage::ProcKill { .. }
        | ServerMessage::SvcAction { .. }
        | ServerMessage::PowerAction { .. } => Some("terminal"),
        ServerMessage::ProcList { .. } | ServerMessage::SvcList { .. } => Some("inventory"),
        _ => None,
    }
}
