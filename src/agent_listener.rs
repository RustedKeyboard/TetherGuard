use crate::alerts::AlertManager;
use crate::audit::AuditLog;
use crate::crypto::{set_private_dir_permissions, set_private_file_permissions};
use crate::jobs::JobStore;
use crate::pki::PkiStore;
use tether_core::{
    accept_client_hello, complete_mtls_handshake, read_frame, sha256_hex, write_frame,
    ClientMessage, DesktopCodec, FrameType, HandshakeRateLimiter, ScriptShell, ServerMessage,
    SystemTelemetry, WireFrame, DESKTOP_WIRE_CODEC_H264, FILE_CHUNK_SIZE, FILE_FLAG_DATA,
    FILE_FLAG_EOF,
};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_rustls::server::StartHandshake;

const MAX_AGENT_CONNECTIONS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_MAX_FAILURES_PER_MIN: usize = 20;
const HANDSHAKE_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const REJECT_AUDIT_COOLDOWN: Duration = Duration::from_secs(10);
const HEARTBEAT_INTERVAL_SECS: u64 = 10;
const AGENT_READ_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_THUMBNAIL_BYTES: usize = 512 * 1024;
const MAX_TELEMETRY_HISTORY: usize = 60;
pub const DEFAULT_THUMBNAIL_REFRESH_SECS: u64 = 15;

#[derive(Clone, Debug, Serialize)]
pub struct TelemetrySample {
    pub epoch: u64,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub disk_percent: f32,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentUpdateProgress {
    pub stage: String,
    pub ok: bool,
    pub detail: String,
    pub updated_epoch: u64,
}

#[derive(Clone)]
pub struct CachedThumbnail {
    pub jpeg_bytes: Vec<u8>,
    pub updated_at_epoch: u64,
}

struct ViewerSlot {
    viewer_id: u64,
    ctrl_tx: mpsc::Sender<WireFrame>,
    video_tx: mpsc::Sender<WireFrame>,
    h264_needs_keyframe: Arc<AtomicBool>,
    last_kf_request: Arc<Mutex<Option<Instant>>>,
}

pub struct ActiveSession {
    pub client_key_id: String,
    pub group_id: String,
    pub group_name: String,
    pub device_name: String,
    pub desktop_codec: DesktopCodec,
    pub permissions: Vec<String>,
    pub peer_addr: String,
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub agent_version: Option<String>,
    pub target_id: Option<String>,
    pub persistence_installed: bool,
    pub telemetry: Option<SystemTelemetry>,
    pub telemetry_history: Vec<TelemetrySample>,
    pub update_status: Option<AgentUpdateProgress>,
    pub last_heartbeat_epoch: u64,
    session_seq: u64,
    to_agent_tx: mpsc::Sender<WireFrame>,
    viewer: Arc<Mutex<Option<ViewerSlot>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Clone, Debug)]
pub struct ActiveSessionSnapshot {
    pub client_key_id: String,
    pub peer_addr: String,
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub agent_version: Option<String>,
    pub target_id: Option<String>,
    pub persistence_installed: bool,
    pub telemetry: Option<SystemTelemetry>,
    pub update_status: Option<AgentUpdateProgress>,
    pub last_heartbeat_epoch: u64,
}

pub struct ViewerAttachment {
    pub client_key_id: String,
    pub group_id: String,
    pub group_name: String,
    pub device_name: String,
    pub os: Option<String>,
    pub desktop_codec: DesktopCodec,
    pub permissions: Vec<String>,
    pub viewer_id: u64,
    pub to_agent_tx: mpsc::Sender<WireFrame>,
    pub from_agent_ctrl_rx: mpsc::Receiver<WireFrame>,
    pub from_agent_video_rx: mpsc::Receiver<WireFrame>,
    viewer_slot: Arc<Mutex<Option<ViewerSlot>>>,
}

impl Drop for ViewerAttachment {
    fn drop(&mut self) {
        if let Ok(mut g) = self.viewer_slot.lock() {
            if g.as_ref().map(|v| v.viewer_id == self.viewer_id).unwrap_or(false) {
                *g = None;
            }
        }
    }
}

pub struct ActiveSessions {
    sessions: Mutex<HashMap<String, ActiveSession>>,
    thumbnails: Mutex<HashMap<String, CachedThumbnail>>,
    thumbnails_dir: Option<PathBuf>,
    handshake_limiter: Mutex<HandshakeRateLimiter>,
    thumbnail_interval_secs: AtomicU64,
    active_handshakes: AtomicUsize,
    next_seq: AtomicU64,
}

impl ActiveSessions {
    #[cfg(test)]
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            thumbnails: Mutex::new(HashMap::new()),
            thumbnails_dir: None,
            handshake_limiter: Mutex::new(HandshakeRateLimiter::new(
                HANDSHAKE_MAX_FAILURES_PER_MIN,
                HANDSHAKE_FAILURE_WINDOW,
                REJECT_AUDIT_COOLDOWN,
            )),
            thumbnail_interval_secs: AtomicU64::new(DEFAULT_THUMBNAIL_REFRESH_SECS),
            active_handshakes: AtomicUsize::new(0),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Initialize `ActiveSessions` with disk-persisted device JPEG thumbnails under `<data_dir>/thumbnails/`.
    pub fn with_data_dir(data_dir: &Path) -> Self {
        let dir = data_dir.join("thumbnails");
        let _ = fs::create_dir_all(&dir);
        set_private_dir_permissions(&dir);

        let mut preloaded = HashMap::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("jpg") {
                    continue;
                }
                let stem = match path.file_stem().and_then(|s| s.to_str()) {
                    Some(s) if !s.is_empty() => s.to_string(),
                    _ => continue,
                };
                if let Ok(bytes) = fs::read(&path) {
                    if bytes.len() >= 4
                        && bytes.len() <= MAX_THUMBNAIL_BYTES
                        && bytes[0] == 0xFF
                        && bytes[1] == 0xD8
                    {
                        let updated_at_epoch = entry
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or_else(now_epoch_secs);
                        preloaded.insert(
                            stem,
                            CachedThumbnail {
                                jpeg_bytes: bytes,
                                updated_at_epoch,
                            },
                        );
                    }
                }
            }
        }

        Self {
            sessions: Mutex::new(HashMap::new()),
            thumbnails: Mutex::new(preloaded),
            thumbnails_dir: Some(dir),
            handshake_limiter: Mutex::new(HandshakeRateLimiter::new(
                HANDSHAKE_MAX_FAILURES_PER_MIN,
                HANDSHAKE_FAILURE_WINDOW,
                REJECT_AUDIT_COOLDOWN,
            )),
            thumbnail_interval_secs: AtomicU64::new(DEFAULT_THUMBNAIL_REFRESH_SECS),
            active_handshakes: AtomicUsize::new(0),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Check whether `peer_ip` has exceeded the failed mTLS handshake threshold in the last 60s.
    pub fn is_ip_rate_limited(&self, peer_ip: &str) -> bool {
        let mut guard = match self.handshake_limiter.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        guard.is_limited(peer_ip)
    }

    /// Record a failed mTLS handshake for `peer_ip`. Returns `(now_limited, should_audit)`.
    pub fn record_handshake_failure(&self, peer_ip: &str) -> (bool, bool) {
        let mut guard = match self.handshake_limiter.lock() {
            Ok(g) => g,
            Err(_) => return (false, false),
        };
        guard.record_failure(peer_ip)
    }

    pub fn clear_handshake_failures(&self, peer_ip: &str) {
        if let Ok(mut guard) = self.handshake_limiter.lock() {
            guard.clear(peer_ip);
        }
    }

    pub fn thumbnail_interval_secs(&self) -> u64 {
        self.thumbnail_interval_secs.load(Ordering::SeqCst)
    }

    /// Update thumbnail refresh interval and broadcast immediately to all connected agents.
    pub fn set_thumbnail_interval_secs(&self, interval_secs: u64) {
        let clamped = if interval_secs == 0 {
            0
        } else {
            interval_secs.clamp(2, 300)
        };
        self.thumbnail_interval_secs.store(clamped, Ordering::SeqCst);
        if let Ok(frame) = WireFrame::control(&ServerMessage::ThumbnailConfig {
            interval_secs: clamped,
        }) {
            if let Ok(guard) = self.sessions.lock() {
                for sess in guard.values() {
                    let _ = sess.to_agent_tx.try_send(frame.clone());
                }
            }
        }
    }

    pub fn store_thumbnail(&self, device_id: &str, jpeg_bytes: Vec<u8>) {
        if jpeg_bytes.len() < 4 || jpeg_bytes.len() > MAX_THUMBNAIL_BYTES {
            return;
        }
        if jpeg_bytes[0] != 0xFF || jpeg_bytes[1] != 0xD8 {
            return;
        }
        if let Some(ref dir) = self.thumbnails_dir {
            let safe_id = crate::sanitize_filename_segment(device_id);
            let final_path = dir.join(format!("{}.jpg", safe_id));
            let tmp_path = dir.join(format!("{}.jpg.tmp", safe_id));
            if fs::write(&tmp_path, &jpeg_bytes).is_ok() {
                set_private_file_permissions(&tmp_path);
                let _ = fs::rename(&tmp_path, &final_path);
                set_private_file_permissions(&final_path);
            }
        }
        if let Ok(mut guard) = self.thumbnails.lock() {
            guard.insert(
                device_id.to_string(),
                CachedThumbnail {
                    jpeg_bytes,
                    updated_at_epoch: now_epoch_secs(),
                },
            );
        }
    }

    pub fn remove_thumbnail(&self, device_id: &str) {
        if let Ok(mut guard) = self.thumbnails.lock() {
            guard.remove(device_id);
        }
        if let Some(ref dir) = self.thumbnails_dir {
            let safe_id = crate::sanitize_filename_segment(device_id);
            let _ = fs::remove_file(dir.join(format!("{}.jpg", safe_id)));
        }
    }

    pub fn set_client_persistence(&self, client_key_id: &str, enabled: bool) -> Result<(), String> {
        let tx = {
            let guard = self
                .sessions
                .lock()
                .map_err(|_| "Session lock poisoned".to_string())?;
            guard
                .get(client_key_id)
                .map(|s| s.to_agent_tx.clone())
                .ok_or_else(|| format!("Client '{}' is offline", client_key_id))?
        };
        let frame = WireFrame::control(&ServerMessage::SetPersistence { enabled })?;
        tx.try_send(frame)
            .map_err(|_| "Agent command queue full or closed".to_string())
    }

    pub fn update_persistence_state(&self, client_key_id: &str, installed: bool) {
        if let Ok(mut guard) = self.sessions.lock() {
            if let Some(s) = guard.get_mut(client_key_id) {
                s.persistence_installed = installed;
            }
        }
    }

    pub fn record_telemetry(&self, client_key_id: &str, telemetry: SystemTelemetry) {
        let mem_percent = if telemetry.mem_total_bytes > 0 {
            ((telemetry.mem_used_bytes as f64 / telemetry.mem_total_bytes as f64) * 100.0) as f32
        } else {
            0.0
        };
        let disk_percent = if telemetry.disk_total_bytes > 0 {
            ((telemetry.disk_used_bytes as f64 / telemetry.disk_total_bytes as f64) * 100.0) as f32
        } else {
            0.0
        };
        let sample = TelemetrySample {
            epoch: now_epoch_secs(),
            cpu_percent: telemetry.cpu_percent,
            mem_percent: (mem_percent * 10.0).round() / 10.0,
            disk_percent: (disk_percent * 10.0).round() / 10.0,
        };
        if let Ok(mut guard) = self.sessions.lock() {
            if let Some(s) = guard.get_mut(client_key_id) {
                s.telemetry = Some(telemetry);
                s.telemetry_history.push(sample);
                if s.telemetry_history.len() > MAX_TELEMETRY_HISTORY {
                    let excess = s.telemetry_history.len() - MAX_TELEMETRY_HISTORY;
                    s.telemetry_history.drain(0..excess);
                }
            }
        }
    }

    pub fn get_telemetry_history(&self, client_key_id: &str) -> Vec<TelemetrySample> {
        self.sessions
            .lock()
            .ok()
            .and_then(|g| g.get(client_key_id).map(|s| s.telemetry_history.clone()))
            .unwrap_or_default()
    }

    pub fn record_update_status(
        &self,
        client_key_id: &str,
        stage: String,
        ok: bool,
        detail: String,
    ) {
        if let Ok(mut guard) = self.sessions.lock() {
            if let Some(s) = guard.get_mut(client_key_id) {
                s.update_status = Some(AgentUpdateProgress {
                    stage,
                    ok,
                    detail,
                    updated_epoch: now_epoch_secs(),
                });
            }
        }
    }

    pub fn dispatch_script(
        &self,
        client_key_id: &str,
        job_id: String,
        shell: ScriptShell,
        script: String,
        timeout_secs: u64,
    ) -> Result<(), String> {
        let tx = {
            let guard = self
                .sessions
                .lock()
                .map_err(|_| "Session lock poisoned".to_string())?;
            guard
                .get(client_key_id)
                .map(|s| s.to_agent_tx.clone())
                .ok_or_else(|| format!("Client '{}' is offline", client_key_id))?
        };
        let frame = WireFrame::control(&ServerMessage::RunScript {
            job_id,
            shell,
            script,
            timeout_secs,
        })?;
        tx.try_send(frame)
            .map_err(|_| "Agent command queue full or closed".to_string())
    }

    /// Streams a freshly stamped & signed agent binary to a connected client over mTLS.
    pub fn dispatch_agent_update(
        &self,
        client_key_id: &str,
        target_version: String,
        exe_bytes: Vec<u8>,
    ) -> Result<u32, String> {
        let tx = {
            let guard = self
                .sessions
                .lock()
                .map_err(|_| "Session lock poisoned".to_string())?;
            guard
                .get(client_key_id)
                .map(|s| s.to_agent_tx.clone())
                .ok_or_else(|| format!("Client '{}' is offline", client_key_id))?
        };
        let update_id = (self.next_seq.fetch_add(1, Ordering::SeqCst) & 0xFFFF_FFFF) as u32;
        let total_size = exe_bytes.len() as u64;
        let sha256 = sha256_hex(&exe_bytes);
        let start_frame = WireFrame::control(&ServerMessage::AgentUpdateStart {
            update_id,
            target_version: target_version.clone(),
            total_size,
            sha256,
        })?;

        self.record_update_status(
            client_key_id,
            "streaming".to_string(),
            true,
            format!("Streaming v{} ({} bytes)", target_version, total_size),
        );

        tokio::spawn(async move {
            if tx.send(start_frame).await.is_err() {
                return;
            }
            for (seq, chunk) in exe_bytes.chunks(FILE_CHUNK_SIZE).enumerate() {
                let frame = WireFrame::update_chunk(update_id, seq as u32, FILE_FLAG_DATA, chunk);
                if tx.send(frame).await.is_err() {
                    return;
                }
            }
            let eof = WireFrame::update_chunk(
                update_id,
                exe_bytes.len().div_ceil(FILE_CHUNK_SIZE) as u32,
                FILE_FLAG_EOF,
                &[],
            );
            let _ = tx.send(eof).await;
        });

        Ok(update_id)
    }

    pub fn get_thumbnail(&self, device_id: &str) -> Option<CachedThumbnail> {
        self.thumbnails
            .lock()
            .ok()
            .and_then(|g| g.get(device_id).cloned())
    }

    pub fn thumbnail_epoch(&self, device_id: &str) -> Option<u64> {
        self.thumbnails
            .lock()
            .ok()
            .and_then(|g| g.get(device_id).map(|t| t.updated_at_epoch))
    }

    pub fn is_online(&self, client_key_id: &str) -> bool {
        self.sessions
            .lock()
            .map(|m| m.contains_key(client_key_id))
            .unwrap_or(false)
    }

    pub fn online_count(&self) -> usize {
        self.sessions.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn snapshots(&self) -> Vec<ActiveSessionSnapshot> {
        self.sessions
            .lock()
            .map(|m| {
                m.values()
                    .map(|s| ActiveSessionSnapshot {
                        client_key_id: s.client_key_id.clone(),
                        peer_addr: s.peer_addr.clone(),
                        hostname: s.hostname.clone(),
                        os: s.os.clone(),
                        agent_version: s.agent_version.clone(),
                        target_id: s.target_id.clone(),
                        persistence_installed: s.persistence_installed,
                        telemetry: s.telemetry.clone(),
                        update_status: s.update_status.clone(),
                        last_heartbeat_epoch: s.last_heartbeat_epoch,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn attach_viewer(&self, client_key_id: &str) -> Option<ViewerAttachment> {
        let guard = self.sessions.lock().ok()?;
        let sess = guard.get(client_key_id)?;
        let viewer_id = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<WireFrame>(128);
        // Shallow video queue prevents multi-second bufferbloat on slower viewer links.
        let (video_tx, video_rx) = mpsc::channel::<WireFrame>(4);
        if let Ok(mut slot) = sess.viewer.lock() {
            *slot = Some(ViewerSlot {
                viewer_id,
                ctrl_tx,
                video_tx,
                h264_needs_keyframe: Arc::new(AtomicBool::new(false)),
                last_kf_request: Arc::new(Mutex::new(None)),
            });
        }
        Some(ViewerAttachment {
            client_key_id: sess.client_key_id.clone(),
            group_id: sess.group_id.clone(),
            group_name: sess.group_name.clone(),
            device_name: sess.device_name.clone(),
            os: sess.os.clone(),
            desktop_codec: sess.desktop_codec,
            permissions: sess.permissions.clone(),
            viewer_id,
            to_agent_tx: sess.to_agent_tx.clone(),
            from_agent_ctrl_rx: ctrl_rx,
            from_agent_video_rx: video_rx,
            viewer_slot: Arc::clone(&sess.viewer),
        })
    }

    fn insert(&self, session: ActiveSession) {
        if let Ok(mut guard) = self.sessions.lock() {
            if let Some(mut prev) = guard.insert(session.client_key_id.clone(), session) {
                if let Some(tx) = prev.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                if let Ok(mut v) = prev.viewer.lock() {
                    *v = None;
                }
            }
        }
    }

    fn update_meta(
        &self,
        client_key_id: &str,
        hostname: Option<String>,
        os: Option<String>,
        desktop_codec: Option<DesktopCodec>,
    ) {
        if let Ok(mut guard) = self.sessions.lock() {
            if let Some(s) = guard.get_mut(client_key_id) {
                s.last_heartbeat_epoch = now_epoch_secs();
                if hostname.is_some() {
                    s.hostname = hostname;
                }
                if os.is_some() {
                    s.os = os;
                }
                if let Some(c) = desktop_codec {
                    s.desktop_codec = c;
                }
            }
        }
    }

    fn remove_if_same_seq(&self, client_key_id: &str, seq: u64) {
        if let Ok(mut guard) = self.sessions.lock() {
            let matches = guard
                .get(client_key_id)
                .map(|s| s.session_seq == seq)
                .unwrap_or(false);
            if matches {
                if let Some(sess) = guard.remove(client_key_id) {
                    if let Ok(mut v) = sess.viewer.lock() {
                        *v = None;
                    }
                }
            }
        }
    }

    /// Immediately terminate a live session for a revoked or deleted client key.
    pub fn disconnect_client_key(&self, client_key_id: &str) -> bool {
        if let Ok(mut guard) = self.sessions.lock() {
            if let Some(mut session) = guard.remove(client_key_id) {
                if let Some(tx) = session.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                if let Ok(mut v) = session.viewer.lock() {
                    *v = None;
                }
                return true;
            }
        }
        false
    }

    /// Immediately terminate ALL live sessions belonging to a deleted Key Group.
    pub fn disconnect_group(&self, group_id: &str) -> usize {
        let mut disconnected = 0;
        if let Ok(mut guard) = self.sessions.lock() {
            let to_remove: Vec<String> = guard
                .iter()
                .filter(|(_, s)| s.group_id == group_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key_id in to_remove {
                if let Some(mut session) = guard.remove(&key_id) {
                    if let Some(tx) = session.shutdown_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Ok(mut v) = session.viewer.lock() {
                        *v = None;
                    }
                    disconnected += 1;
                }
            }
        }
        disconnected
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn run_agent_server(
    listener: TcpListener,
    pki: Arc<RwLock<PkiStore>>,
    sessions: Arc<ActiveSessions>,
    audit: Arc<AuditLog>,
    alerts: Arc<AlertManager>,
    jobs: Arc<JobStore>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                let peer_ip = addr.ip().to_string();
                if sessions.is_ip_rate_limited(&peer_ip) {
                    drop(stream);
                    continue;
                }
                let current = sessions.active_handshakes.fetch_add(1, Ordering::SeqCst) + 1;
                if current > MAX_AGENT_CONNECTIONS {
                    sessions.active_handshakes.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let pki_clone = Arc::clone(&pki);
                let sessions_clone = Arc::clone(&sessions);
                let audit_clone = Arc::clone(&audit);
                let alerts_clone = Arc::clone(&alerts);
                let jobs_clone = Arc::clone(&jobs);
                tokio::spawn(async move {
                    handle_agent_connection(
                        stream,
                        &pki_clone,
                        &sessions_clone,
                        &audit_clone,
                        &alerts_clone,
                        &jobs_clone,
                    )
                    .await;
                    sessions_clone
                        .active_handshakes
                        .fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => {
                eprintln!("[mTLS] Accept error: {}", e);
                time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_agent_connection(
    stream: TcpStream,
    pki: &Arc<RwLock<PkiStore>>,
    sessions: &Arc<ActiveSessions>,
    audit: &Arc<AuditLog>,
    alerts: &Arc<AlertManager>,
    jobs: &Arc<JobStore>,
) {
    // Step 1: Read TLS ClientHello lazily to inspect SNI and route to exact Key Group CA.
    let inspected = match accept_client_hello(stream, HANDSHAKE_TIMEOUT).await {
        Ok(i) => i,
        Err(rej) => {
            eprintln!(
                "[mTLS] Rejected connection from {}: {} ({})",
                rej.peer_addr, rej.reason, rej.detail
            );
            let (limited, should_audit) = sessions.record_handshake_failure(&rej.peer_ip);
            if should_audit {
                let action = if limited {
                    "agent.rate_limited"
                } else {
                    "agent.rejected"
                };
                audit.record("agent", &rej.peer_ip, action, &rej.target, "denied", &rej.reason);
            }
            return;
        }
    };

    handle_agent_accepted_client_hello(
        inspected.start_handshake,
        inspected.peer_addr,
        inspected.peer_ip,
        inspected.group_id,
        pki,
        sessions,
        audit,
        alerts,
        jobs,
    )
    .await;
}

/// Complete an mTLS 1.3 agent session from an already-inspected TLS `StartHandshake`
/// (shared by both the dedicated `--agent-bind-addr` listener and single-port SNI multiplexing
/// on the main HTTPS `--bind-addr` listener).
#[allow(clippy::too_many_arguments)]
pub async fn handle_agent_accepted_client_hello(
    start_handshake: StartHandshake<TcpStream>,
    peer_addr: String,
    peer_ip: String,
    group_id: String,
    pki: &Arc<RwLock<PkiStore>>,
    sessions: &Arc<ActiveSessions>,
    audit: &Arc<AuditLog>,
    alerts: &Arc<AlertManager>,
    jobs: &Arc<JobStore>,
) {
    if sessions.is_ip_rate_limited(&peer_ip) {
        return;
    }

    let record_reject = |target: &str, reason: &str| {
        let (limited, should_audit) = sessions.record_handshake_failure(&peer_ip);
        if should_audit {
            let action = if limited {
                "agent.rate_limited"
            } else {
                "agent.rejected"
            };
            audit.record("agent", &peer_ip, action, target, "denied", reason);
        }
    };

    let server_config = {
        let guard = match pki.read() {
            Ok(g) => g,
            Err(_) => return,
        };
        match guard.get_group_tls_config(&group_id) {
            Some(cfg) => cfg,
            None => {
                eprintln!(
                    "[mTLS] Rejected connection from {}: key group '{}' does not exist or was deleted",
                    peer_addr, group_id
                );
                record_reject(&group_id, "Unknown or deleted key group");
                return;
            }
        }
    };

    // Step 2 & 3: Complete TLS 1.3 mutual authentication handshake and extract peer leaf SHA-256.
    let accepted = match complete_mtls_handshake(
        start_handshake,
        server_config,
        HANDSHAKE_TIMEOUT,
        &peer_addr,
        &peer_ip,
        &group_id,
    )
    .await
    {
        Ok(a) => a,
        Err(rej) => {
            eprintln!(
                "[mTLS] Rejected client from {} (group '{}'): {} ({})",
                rej.peer_addr, group_id, rej.reason, rej.detail
            );
            record_reject(&rej.target, &rej.reason);
            return;
        }
    };
    let mut tls_stream = accepted.stream;
    let client_cert_sha256 = accepted.peer_cert_sha256;

    let authorized = {
        let guard = match pki.read() {
            Ok(g) => g,
            Err(_) => return,
        };
        guard.authorize_client_cert(&group_id, &client_cert_sha256)
    };

    let (group, key_record) = match authorized {
        Some(pair) => pair,
        None => {
            eprintln!(
                "[mTLS] Rejected revoked or unknown client key from {} (group '{}', cert='{}')",
                peer_addr,
                group_id,
                &client_cert_sha256[..16]
            );
            record_reject(&group_id, "Revoked or unregistered client key");
            if let Ok(rev) = WireFrame::control(&ServerMessage::Revoked {
                reason: "Client key is revoked or no longer registered on this server".to_string(),
            }) {
                let _ = write_frame(&mut tls_stream, &rev).await;
            }
            return;
        }
    };

    sessions.clear_handshake_failures(&peer_ip);
    if let Ok(mut guard) = pki.write() {
        if guard.promote_pending_cert_if_matched(&key_record.id, &client_cert_sha256) {
            audit.record(
                "agent",
                &peer_addr,
                "agent.updated_cert_promoted",
                &key_record.device_name,
                "ok",
                &format!("Promoted upgraded cert for key {}", key_record.id),
            );
        }
    }

    let (raw_reader, raw_writer) = tokio::io::split(tls_stream);
    let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, raw_reader);
    let mut writer = tokio::io::BufWriter::with_capacity(64 * 1024, raw_writer);

    // Step 4: Expect Hello control frame immediately.
    let hello_frame = match time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut reader)).await {
        Ok(Ok(Some(f))) if f.frame_type == FrameType::ControlJson => f,
        _ => return,
    };

    let (hostname, os, agent_version, reported_codec, persistence_installed, target_id, machine_id) =
        match serde_json::from_slice::<ClientMessage>(&hello_frame.payload) {
            Ok(ClientMessage::Hello {
                hostname,
                os,
                agent_version,
                desktop_codec,
                persistence_installed,
                target_id,
                machine_id,
                ..
            }) => (
                hostname,
                os,
                agent_version,
                desktop_codec,
                persistence_installed,
                target_id,
                machine_id,
            ),
            _ => return,
        };

    // Reusable "Use Computer Name" fleet enrollment key: mint a unique per-machine mTLS
    // certificate named after the computer's hostname and send it over this encrypted mTLS tunnel.
    if key_record.is_enrollment_key {
        let enrolled = match pki.write() {
            Ok(mut guard) => {
                let res = guard.enroll_device_from_fleet_key(&key_record.id, &hostname, machine_id);
                if res.is_ok() {
                    guard.record_client_activity(
                        &key_record.id,
                        Some(&hostname),
                        Some(&os),
                        Some(&peer_addr),
                    );
                }
                res
            }
            Err(_) => Err("PKI store lock poisoned".to_string()),
        };
        match enrolled {
            Ok((new_rec, cert_pem, key_pem)) => {
                audit.record(
                    "agent",
                    &peer_addr,
                    "agent.auto_enrolled",
                    &new_rec.device_name,
                    "ok",
                    &format!(
                        "key={} via_fleet_key={} host={} os={}",
                        new_rec.id, key_record.id, hostname, os
                    ),
                );
                if let Ok(wf) = WireFrame::control(&ServerMessage::EnrollIdentity {
                    client_key_id: new_rec.id,
                    device_name: new_rec.device_name,
                    client_cert_pem: cert_pem,
                    client_key_pem: key_pem,
                }) {
                    let _ = write_frame(&mut writer, &wf).await;
                }
            }
            Err(reason) => {
                audit.record(
                    "agent",
                    &peer_addr,
                    "agent.enroll_denied",
                    &hostname,
                    "denied",
                    &reason,
                );
                if let Ok(wf) = WireFrame::control(&ServerMessage::Revoked { reason }) {
                    let _ = write_frame(&mut writer, &wf).await;
                }
            }
        }
        return;
    }

    let welcome = ServerMessage::Welcome {
        client_key_id: key_record.id.clone(),
        group_id: group.id.clone(),
        group_name: group.name.clone(),
        permissions: group.permissions.clone(),
        heartbeat_interval_secs: HEARTBEAT_INTERVAL_SECS,
        thumbnail_interval_secs: sessions.thumbnail_interval_secs(),
    };
    if let Ok(wf) = WireFrame::control(&welcome) {
        if write_frame(&mut writer, &wf).await.is_err() {
            return;
        }
    }

    if let Ok(mut guard) = pki.write() {
        guard.record_client_activity(
            &key_record.id,
            Some(&hostname),
            Some(&os),
            Some(&peer_addr),
        );
    }

    let (to_agent_tx, mut to_agent_rx) = mpsc::channel::<WireFrame>(256);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let viewer_slot: Arc<Mutex<Option<ViewerSlot>>> = Arc::new(Mutex::new(None));
    let session_seq = sessions.next_seq.fetch_add(1, Ordering::SeqCst);
    let now = now_epoch_secs();

    sessions.insert(ActiveSession {
        client_key_id: key_record.id.clone(),
        group_id: group.id.clone(),
        group_name: group.name.clone(),
        device_name: key_record.device_name.clone(),
        desktop_codec: reported_codec,
        permissions: group.permissions.clone(),
        peer_addr: peer_addr.clone(),
        hostname: Some(hostname),
        os: Some(os),
        agent_version: Some(agent_version),
        target_id,
        persistence_installed,
        telemetry: None,
        telemetry_history: Vec::new(),
        update_status: None,
        last_heartbeat_epoch: now,
        session_seq,
        to_agent_tx: to_agent_tx.clone(),
        viewer: Arc::clone(&viewer_slot),
        shutdown_tx: Some(shutdown_tx),
    });

    println!(
        "[mTLS] Client authenticated: device='{}' key='{}' group='{}' ({}) from {}",
        key_record.device_name, key_record.id, group.name, group.id, peer_addr
    );
    audit.record(
        "agent",
        &peer_addr,
        "agent.connected",
        &key_record.device_name,
        "ok",
        &format!("key={} group={}", key_record.id, group.name),
    );

    // Writer task drains outbound frames to the agent and responds immediately to shutdown.
    let writer_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    if let Ok(rev) = WireFrame::control(&ServerMessage::Revoked {
                        reason: "Client key or key group was revoked by server administrator".to_string(),
                    }) {
                        let _ = write_frame(&mut writer, &rev).await;
                    }
                    break;
                }
                maybe_frame = to_agent_rx.recv() => {
                    match maybe_frame {
                        Some(frame) => {
                            if write_frame(&mut writer, &frame).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    let device_id = format!("mtls_{}", crate::sanitize_filename_segment(&key_record.device_name));

    // Reader loop processes heartbeats, device thumbnails, and forwards all remote-control traffic to the attached viewer.
    loop {
        if writer_handle.is_finished() {
            break;
        }
        let next = time::timeout(AGENT_READ_TIMEOUT, read_frame(&mut reader)).await;
        match next {
            Ok(Ok(Some(frame))) => match frame.frame_type {
                FrameType::Thumbnail => {
                    sessions.store_thumbnail(&device_id, frame.payload);
                }
                FrameType::ControlJson => {
                    match serde_json::from_slice::<ClientMessage>(&frame.payload) {
                        Ok(ClientMessage::Heartbeat { telemetry, .. }) => {
                            let still_ok = pki
                                .read()
                                .map(|g| {
                                    g.authorize_client_cert(&group.id, &client_cert_sha256)
                                        .is_some()
                                })
                                .unwrap_or(false);
                            if !still_ok {
                                break;
                            }
                            sessions.update_meta(&key_record.id, None, None, None);
                            if let Some(telem) = telemetry {
                                alerts.evaluate_telemetry(
                                    &key_record.device_name,
                                    &key_record.id,
                                    &telem,
                                );
                                sessions.record_telemetry(&key_record.id, telem);
                            }
                            if let Ok(mut guard) = pki.write() {
                                guard.record_client_activity(
                                    &key_record.id,
                                    None,
                                    None,
                                    Some(&peer_addr),
                                );
                            }
                            if let Ok(ack) = WireFrame::control(&ServerMessage::HeartbeatAck {
                                server_time: now_epoch_secs(),
                            }) {
                                if to_agent_tx.send(ack).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(ClientMessage::Hello {
                            hostname,
                            os,
                            desktop_codec,
                            persistence_installed,
                            ..
                        }) => {
                            sessions.update_meta(
                                &key_record.id,
                                Some(hostname.clone()),
                                Some(os.clone()),
                                Some(desktop_codec),
                            );
                            sessions.update_persistence_state(&key_record.id, persistence_installed);
                            if let Ok(mut guard) = pki.write() {
                                guard.record_client_activity(
                                    &key_record.id,
                                    Some(&hostname),
                                    Some(&os),
                                    Some(&peer_addr),
                                );
                            }
                        }
                        Ok(ClientMessage::PersistenceStatus { installed, detail }) => {
                            sessions.update_persistence_state(&key_record.id, installed);
                            println!(
                                "[mTLS] Client '{}' persistence={}: {}",
                                key_record.id, installed, detail
                            );
                        }
                        Ok(ClientMessage::ScriptResult {
                            job_id,
                            exit_code,
                            stdout,
                            stderr,
                            duration_ms,
                            timed_out,
                        }) => {
                            jobs.record_target_result(
                                &job_id,
                                &key_record.id,
                                exit_code,
                                stdout,
                                stderr,
                                duration_ms,
                                timed_out,
                            );
                        }
                        Ok(ClientMessage::AgentUpdateStatus {
                            stage, ok, detail, ..
                        }) => {
                            sessions.record_update_status(
                                &key_record.id,
                                stage.clone(),
                                ok,
                                detail.clone(),
                            );
                            audit.record(
                                "agent",
                                &peer_addr,
                                "agent.update_status",
                                &key_record.device_name,
                                if ok { "ok" } else { "error" },
                                &format!("[{}] {}", stage, detail),
                            );
                        }
                        Ok(_) => {
                            forward_ctrl_to_viewer(&viewer_slot, frame).await;
                        }
                        Err(_) => {}
                    }
                }
                FrameType::DesktopFrame => {
                    forward_video_to_viewer(&viewer_slot, &to_agent_tx, frame);
                }
                FrameType::TerminalData | FrameType::FileChunk | FrameType::UpdateChunk => {
                    forward_ctrl_to_viewer(&viewer_slot, frame).await;
                }
            },
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
        }
    }

    sessions.remove_if_same_seq(&key_record.id, session_seq);
    drop(to_agent_tx);
    writer_handle.abort();
    println!(
        "[mTLS] Client disconnected: device='{}' key='{}' from {}",
        key_record.device_name, key_record.id, peer_addr
    );
    audit.record(
        "agent",
        &peer_addr,
        "agent.disconnected",
        &key_record.device_name,
        "ok",
        &format!("key={}", key_record.id),
    );
    alerts.schedule_offline_check(
        key_record.device_name.clone(),
        key_record.id.clone(),
        Arc::clone(sessions),
    );
}

async fn forward_ctrl_to_viewer(viewer_slot: &Arc<Mutex<Option<ViewerSlot>>>, frame: WireFrame) {
    let tx_opt = viewer_slot
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|v| v.ctrl_tx.clone()));
    if let Some(tx) = tx_opt {
        let _ = tx.send(frame).await;
    }
}

fn forward_video_to_viewer(
    viewer_slot: &Arc<Mutex<Option<ViewerSlot>>>,
    to_agent_tx: &mpsc::Sender<WireFrame>,
    frame: WireFrame,
) {
    let slot_info = viewer_slot.lock().ok().and_then(|g| {
        g.as_ref().map(|v| {
            (
                v.video_tx.clone(),
                Arc::clone(&v.h264_needs_keyframe),
                Arc::clone(&v.last_kf_request),
            )
        })
    });
    let (video_tx, h264_needs_kf, last_kf_req) = match slot_info {
        Some(v) => v,
        None => return,
    };

    let (session_id, codec, is_key) = if frame.payload.len() >= 6 {
        let sid = u32::from_be_bytes([
            frame.payload[0],
            frame.payload[1],
            frame.payload[2],
            frame.payload[3],
        ]);
        (sid, frame.payload[4], (frame.payload[5] & 1) != 0)
    } else {
        (0, 0, false)
    };

    let request_kf = || {
        if session_id == 0 {
            return;
        }
        let should_send = match last_kf_req.lock() {
            Ok(mut guard) => {
                let allow = guard
                    .map(|t| t.elapsed() >= Duration::from_millis(400))
                    .unwrap_or(true);
                if allow {
                    *guard = Some(Instant::now());
                }
                allow
            }
            Err(_) => false,
        };
        if should_send {
            if let Ok(req) =
                WireFrame::control(&ServerMessage::DesktopRequestKeyframe { session_id })
            {
                let _ = to_agent_tx.try_send(req);
            }
        }
    };

    if codec == DESKTOP_WIRE_CODEC_H264 {
        if is_key {
            if video_tx.try_send(frame).is_ok() {
                h264_needs_kf.store(false, Ordering::Relaxed);
            } else {
                h264_needs_kf.store(true, Ordering::Relaxed);
                request_kf();
            }
        } else if h264_needs_kf.load(Ordering::Relaxed) {
            // Drop stale delta frames while waiting for recovery IDR keyframe.
            request_kf();
        } else if video_tx.try_send(frame).is_err() {
            h264_needs_kf.store(true, Ordering::Relaxed);
            request_kf();
        }
    } else if video_tx.try_send(frame).is_err() && !is_key {
        // Dropped a JPEG dirty-tile delta frame: ask for a fresh full frame so no tile stays stale.
        request_kf();
    }
}
