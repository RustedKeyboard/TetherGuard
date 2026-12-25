mod files;
mod jni_bridge;
mod shell;

use files::AndroidFileManager;
use tether_core::{
    build_tls_client_config_for_stamped, read_frame, verify_profile_input, write_frame,
    ClientMessage, DesktopCodec, FrameType, MonitorInfo, MouseButtonKind, RemoteInput,
    ServerMessage, StampedClientConfig, SystemTelemetry, WireFrame, DESKTOP_WIRE_CODEC_JPEG_TILES,
};
use rustls_pki_types::ServerName;
use shell::AndroidShellManager;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time;
use tokio_rustls::TlsConnector;

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Host callbacks implemented by Android Kotlin (`NativeBridge`) or unit tests.
pub trait AndroidHostCallbacks: Send + Sync + 'static {
    fn on_state_changed(&self, state: &str, detail: &str);
    fn on_desktop_control(&self, active: bool, quality: u8, fps: u8);
    fn on_pointer_event(&self, action: &str, nx: f64, ny: f64, button: u8, delta_y: i32);
    fn on_key_event(&self, action: &str, code: &str, key: &str);
    fn on_clipboard_set(&self, text: &str);
    fn on_clipboard_get(&self) -> Option<String>;
    fn on_telemetry_snapshot(&self) -> Option<SystemTelemetry>;
    fn on_device_model(&self) -> String {
        "Android-Device".to_string()
    }
}

struct SharedScreenState {
    active_session_id: AtomicU32,
    last_width: AtomicU32,
    last_height: AtomicU32,
    thumb_interval_secs: AtomicU64,
    last_thumb_sent_ms: AtomicU64,
    video_tx: Mutex<Option<mpsc::Sender<WireFrame>>>,
    high_tx: Mutex<Option<mpsc::Sender<WireFrame>>>,
    start_instant: Instant,
}

impl SharedScreenState {
    fn new() -> Self {
        Self {
            active_session_id: AtomicU32::new(0),
            last_width: AtomicU32::new(1080),
            last_height: AtomicU32::new(1920),
            thumb_interval_secs: AtomicU64::new(15),
            last_thumb_sent_ms: AtomicU64::new(0),
            video_tx: Mutex::new(None),
            high_tx: Mutex::new(None),
            start_instant: Instant::now(),
        }
    }

    fn set_channels(&self, high: Option<mpsc::Sender<WireFrame>>, video: Option<mpsc::Sender<WireFrame>>) {
        if let Ok(mut g) = self.high_tx.lock() {
            *g = high;
        }
        if let Ok(mut g) = self.video_tx.lock() {
            *g = video;
        }
    }
}

/// Handle to a running background Android mTLS 1.3 Tether agent session.
pub struct AndroidAgentHandle {
    config: StampedClientConfig,
    running: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    screen: Arc<SharedScreenState>,
}

impl AndroidAgentHandle {
    pub fn start(
        profile_input: &str,
        storage_root: PathBuf,
        callbacks: Arc<dyn AndroidHostCallbacks>,
    ) -> Result<Self, String> {
        let config = verify_profile_input(profile_input)?;
        let running = Arc::new(AtomicBool::new(true));
        let (stop_tx, stop_rx) = watch::channel(false);
        let screen = Arc::new(SharedScreenState::new());

        let bg_cfg = config.clone();
        let bg_running = Arc::clone(&running);
        let bg_screen = Arc::clone(&screen);
        let bg_cb = Arc::clone(&callbacks);

        std::thread::Builder::new()
            .name("tether-android-agent".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        bg_cb.on_state_changed("error", &format!("Tokio init failed: {}", e));
                        bg_running.store(false, Ordering::SeqCst);
                        return;
                    }
                };
                rt.block_on(agent_reconnect_loop(
                    bg_cfg,
                    storage_root,
                    bg_cb,
                    bg_screen,
                    stop_rx,
                ));
                bg_running.store(false, Ordering::SeqCst);
            })
            .map_err(|e| format!("Failed to spawn Android agent thread: {}", e))?;

        Ok(Self {
            config,
            running,
            stop_tx,
            screen,
        })
    }

    pub fn config(&self) -> &StampedClientConfig {
        &self.config
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Push a freshly captured screen JPEG frame from Android `MediaProjection`.
    /// Encodes as a full-screen `DesktopFrame` tile if a viewer is attached, AND updates
    /// the periodic dashboard JPEG thumbnail.
    pub fn push_screen_jpeg(&self, width: u32, height: u32, jpeg_bytes: Vec<u8>) {
        if jpeg_bytes.is_empty() || width == 0 || height == 0 {
            return;
        }
        self.screen.last_width.store(width, Ordering::Relaxed);
        self.screen.last_height.store(height, Ordering::Relaxed);

        let sid = self.screen.active_session_id.load(Ordering::Relaxed);
        if sid != 0 {
            let frame = encode_single_jpeg_desktop_frame(sid, width, height, &jpeg_bytes);
            if let Ok(guard) = self.screen.video_tx.lock() {
                if let Some(ref tx) = *guard {
                    let _ = tx.try_send(frame);
                }
            }
        }

        let thumb_secs = self.screen.thumb_interval_secs.load(Ordering::Relaxed);
        if thumb_secs > 0 {
            let now_ms = self.screen.start_instant.elapsed().as_millis() as u64;
            let last_ms = self.screen.last_thumb_sent_ms.load(Ordering::Relaxed);
            if last_ms == 0 || now_ms.saturating_sub(last_ms) >= thumb_secs * 1000 {
                self.screen.last_thumb_sent_ms.store(now_ms, Ordering::Relaxed);
                let thumb = WireFrame {
                    frame_type: FrameType::Thumbnail,
                    payload: jpeg_bytes,
                };
                if let Ok(guard) = self.screen.high_tx.lock() {
                    if let Some(ref tx) = *guard {
                        let _ = tx.try_send(thumb);
                    }
                }
            }
        }
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        self.screen.active_session_id.store(0, Ordering::SeqCst);
        self.screen.set_channels(None, None);
    }
}

impl Drop for AndroidAgentHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn encode_single_jpeg_desktop_frame(
    session_id: u32,
    width: u32,
    height: u32,
    jpeg_bytes: &[u8],
) -> WireFrame {
    let w = width.min(u16::MAX as u32) as u16;
    let h = height.min(u16::MAX as u32) as u16;
    let mut payload = Vec::with_capacity(24 + jpeg_bytes.len());
    payload.extend_from_slice(&session_id.to_be_bytes());
    payload.push(DESKTOP_WIRE_CODEC_JPEG_TILES);
    payload.push(1); // full frame
    payload.extend_from_slice(&w.to_be_bytes());
    payload.extend_from_slice(&h.to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes()); // 1 tile
    payload.extend_from_slice(&0u16.to_be_bytes()); // tx
    payload.extend_from_slice(&0u16.to_be_bytes()); // ty
    payload.extend_from_slice(&w.to_be_bytes()); // tw
    payload.extend_from_slice(&h.to_be_bytes()); // th
    payload.extend_from_slice(&(jpeg_bytes.len() as u32).to_be_bytes());
    payload.extend_from_slice(jpeg_bytes);
    WireFrame {
        frame_type: FrameType::DesktopFrame,
        payload,
    }
}

enum SessionOutcome {
    Stopped,
    Revoked(String),
    Disconnected(String),
}

async fn agent_reconnect_loop(
    config: StampedClientConfig,
    storage_root: PathBuf,
    callbacks: Arc<dyn AndroidHostCallbacks>,
    screen: Arc<SharedScreenState>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut endpoints = vec![config.server_addr.clone()];
    if let Some(ref fb) = config.fallback_server_addr {
        let trimmed = fb.trim();
        if !trimmed.is_empty() && trimmed != config.server_addr {
            endpoints.push(trimmed.to_string());
        }
    }
    let mut ep_idx = 0usize;
    let mut backoff_secs = 2u64;

    loop {
        if *stop_rx.borrow() {
            callbacks.on_state_changed("disconnected", "Stopped by user");
            return;
        }
        let target_addr = &endpoints[ep_idx % endpoints.len()];
        callbacks.on_state_changed("connecting", &format!("Connecting to {}...", target_addr));

        match run_single_session(
            &config,
            target_addr,
            &storage_root,
            Arc::clone(&callbacks),
            Arc::clone(&screen),
            stop_rx.clone(),
        )
        .await
        {
            SessionOutcome::Stopped => {
                callbacks.on_state_changed("disconnected", "Stopped by user");
                return;
            }
            SessionOutcome::Revoked(reason) => {
                callbacks.on_desktop_control(false, 70, 10);
                callbacks.on_state_changed("revoked", &reason);
                return;
            }
            SessionOutcome::Disconnected(err) => {
                callbacks.on_desktop_control(false, 70, 10);
                screen.active_session_id.store(0, Ordering::SeqCst);
                screen.set_channels(None, None);
                if endpoints.len() > 1 {
                    ep_idx = (ep_idx + 1) % endpoints.len();
                }
                callbacks.on_state_changed(
                    "disconnected",
                    &format!("{} — retrying in {}s", err, backoff_secs),
                );
                let sleep_dur = Duration::from_secs(backoff_secs);
                tokio::select! {
                    _ = time::sleep(sleep_dur) => {}
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            callbacks.on_state_changed("disconnected", "Stopped by user");
                            return;
                        }
                    }
                }
                backoff_secs = (backoff_secs * 2).min(30);
            }
        }
    }
}

async fn run_single_session(
    config: &StampedClientConfig,
    connect_addr: &str,
    storage_root: &PathBuf,
    callbacks: Arc<dyn AndroidHostCallbacks>,
    screen: Arc<SharedScreenState>,
    mut stop_rx: watch::Receiver<bool>,
) -> SessionOutcome {
    let tls_cfg = match build_tls_client_config_for_stamped(config) {
        Ok(c) => c,
        Err(e) => return SessionOutcome::Disconnected(e),
    };
    let sni = match ServerName::try_from(config.server_sni.clone()) {
        Ok(s) => s,
        Err(e) => return SessionOutcome::Disconnected(format!("Invalid SNI: {}", e)),
    };

    let tcp = match time::timeout(Duration::from_secs(10), TcpStream::connect(connect_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return SessionOutcome::Disconnected(format!("TCP connect '{}' failed: {}", connect_addr, e))
        }
        Err(_) => {
            return SessionOutcome::Disconnected(format!("TCP connect '{}' timed out", connect_addr))
        }
    };
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(tls_cfg);
    let tls = match time::timeout(Duration::from_secs(10), connector.connect(sni, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return SessionOutcome::Disconnected(format!("mTLS 1.3 handshake failed: {}", e))
        }
        Err(_) => return SessionOutcome::Disconnected("mTLS 1.3 handshake timed out".to_string()),
    };

    let (mut reader, mut writer) = tokio::io::split(tls);

    let hello = ClientMessage::Hello {
        hostname: callbacks.on_device_model(),
        os: "android".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: AGENT_VERSION.to_string(),
        desktop_codec: DesktopCodec::JpegTiles,
        persistence_installed: config.auto_persist,
        target_id: Some("android-apk".to_string()),
        machine_id: None,
    };
    let hello_frame = match WireFrame::control(&hello) {
        Ok(f) => f,
        Err(e) => return SessionOutcome::Disconnected(e),
    };
    if let Err(e) = write_frame(&mut writer, &hello_frame).await {
        return SessionOutcome::Disconnected(e);
    }

    let (hb_secs, thumb_secs) =
        match time::timeout(Duration::from_secs(10), read_frame(&mut reader)).await {
            Ok(Ok(Some(f))) if f.frame_type == FrameType::ControlJson => {
                match serde_json::from_slice::<ServerMessage>(&f.payload) {
                    Ok(ServerMessage::Welcome {
                        heartbeat_interval_secs,
                        thumbnail_interval_secs,
                        group_name,
                        ..
                    }) => {
                        callbacks.on_state_changed(
                            "connected",
                            &format!("Connected to {} ({})", connect_addr, group_name),
                        );
                        (
                            heartbeat_interval_secs.clamp(2, 120),
                            if thumbnail_interval_secs == 0 {
                                0
                            } else {
                                thumbnail_interval_secs.clamp(2, 300)
                            },
                        )
                    }
                    Ok(ServerMessage::Revoked { reason }) => return SessionOutcome::Revoked(reason),
                    Ok(other) => {
                        return SessionOutcome::Disconnected(format!(
                            "Unexpected welcome message: {:?}",
                            other
                        ))
                    }
                    Err(e) => return SessionOutcome::Disconnected(format!("Bad welcome JSON: {}", e)),
                }
            }
            Ok(Ok(None)) => {
                return SessionOutcome::Disconnected(
                    "Server closed connection (key may be revoked)".to_string(),
                )
            }
            Ok(Ok(Some(_))) => {
                return SessionOutcome::Disconnected("Unexpected binary frame before welcome".to_string())
            }
            Ok(Err(e)) => return SessionOutcome::Disconnected(e),
            Err(_) => return SessionOutcome::Disconnected("Timed out waiting for welcome".to_string()),
        };

    screen.thumb_interval_secs.store(thumb_secs, Ordering::Relaxed);

    let (high_tx, mut high_rx) = mpsc::channel::<WireFrame>(256);
    let (video_tx, mut video_rx) = mpsc::channel::<WireFrame>(4);
    screen.set_channels(Some(high_tx.clone()), Some(video_tx.clone()));

    let writer_task = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                m = high_rx.recv() => match m {
                    Some(f) => f,
                    None => break,
                },
                v = video_rx.recv() => match v {
                    Some(f) => f,
                    None => break,
                },
            };
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    });

    // Send initial heartbeat with telemetry right away
    let start_instant = Instant::now();
    if let Ok(init_hb) = WireFrame::control(&ClientMessage::Heartbeat {
        uptime_secs: 0,
        telemetry: callbacks.on_telemetry_snapshot(),
    }) {
        let _ = high_tx.try_send(init_hb);
    }

    let mut hb_interval = time::interval(Duration::from_secs(hb_secs));
    hb_interval.tick().await; // consume immediate tick

    let mut file_mgr = AndroidFileManager::new(storage_root.clone());
    let mut shell_mgr = AndroidShellManager::new();

    let outcome = loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break SessionOutcome::Stopped;
                }
            }
            _ = hb_interval.tick() => {
                let hb = ClientMessage::Heartbeat {
                    uptime_secs: start_instant.elapsed().as_secs(),
                    telemetry: callbacks.on_telemetry_snapshot(),
                };
                if let Ok(f) = WireFrame::control(&hb) {
                    if high_tx.send(f).await.is_err() {
                        break SessionOutcome::Disconnected("Writer closed".to_string());
                    }
                }
            }
            read_res = read_frame(&mut reader) => {
                match read_res {
                    Ok(Some(frame)) => match frame.frame_type {
                        FrameType::ControlJson => {
                            let Ok(msg) = serde_json::from_slice::<ServerMessage>(&frame.payload) else {
                                continue;
                            };
                            match msg {
                                ServerMessage::Revoked { reason } => {
                                    break SessionOutcome::Revoked(reason);
                                }
                                ServerMessage::HeartbeatAck { .. } | ServerMessage::Welcome { .. } | ServerMessage::Error { .. } => {}
                                ServerMessage::ThumbnailConfig { interval_secs } => {
                                    screen.thumb_interval_secs.store(interval_secs, Ordering::Relaxed);
                                }
                                ServerMessage::SetPersistence { enabled } => {
                                    if let Ok(f) = WireFrame::control(&ClientMessage::PersistenceStatus {
                                        installed: enabled,
                                        detail: "Managed by Android BootReceiver".to_string(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::DesktopStart { session_id, quality, fps, .. } => {
                                    screen.active_session_id.store(session_id, Ordering::SeqCst);
                                    let w = screen.last_width.load(Ordering::Relaxed);
                                    let h = screen.last_height.load(Ordering::Relaxed);
                                    if let Ok(mon) = WireFrame::control(&ClientMessage::DesktopMonitors {
                                        session_id,
                                        monitors: vec![MonitorInfo {
                                            index: 0,
                                            name: callbacks.on_device_model(),
                                            x: 0,
                                            y: 0,
                                            width: w,
                                            height: h,
                                            is_primary: true,
                                            scale_factor: 1.0,
                                        }],
                                        active_monitor: 0,
                                        active_codec: DesktopCodec::JpegTiles,
                                    }) {
                                        let _ = high_tx.try_send(mon);
                                    }
                                    callbacks.on_desktop_control(true, quality.clamp(30, 95), fps.clamp(1, 30));
                                }
                                ServerMessage::DesktopUpdate { quality, fps, .. } => {
                                    callbacks.on_desktop_control(
                                        true,
                                        quality.unwrap_or(70).clamp(30, 95),
                                        fps.unwrap_or(10).clamp(1, 30),
                                    );
                                }
                                ServerMessage::DesktopRequestKeyframe { .. } => {
                                    callbacks.on_desktop_control(true, 70, 10);
                                }
                                ServerMessage::DesktopStop { .. } => {
                                    screen.active_session_id.store(0, Ordering::SeqCst);
                                    callbacks.on_desktop_control(false, 70, 10);
                                }
                                ServerMessage::DesktopListMonitors { session_id } => {
                                    let w = screen.last_width.load(Ordering::Relaxed);
                                    let h = screen.last_height.load(Ordering::Relaxed);
                                    if let Ok(mon) = WireFrame::control(&ClientMessage::DesktopMonitors {
                                        session_id,
                                        monitors: vec![MonitorInfo {
                                            index: 0,
                                            name: callbacks.on_device_model(),
                                            x: 0,
                                            y: 0,
                                            width: w,
                                            height: h,
                                            is_primary: true,
                                            scale_factor: 1.0,
                                        }],
                                        active_monitor: 0,
                                        active_codec: DesktopCodec::JpegTiles,
                                    }) {
                                        let _ = high_tx.try_send(mon);
                                    }
                                }
                                ServerMessage::InputEvent { event, .. } => {
                                    dispatch_android_input(&*callbacks, event);
                                }
                                ServerMessage::ClipboardGet { req_id } => {
                                    let text = callbacks.on_clipboard_get().unwrap_or_default();
                                    if let Ok(f) = WireFrame::control(&ClientMessage::ClipboardData {
                                        req_id,
                                        text,
                                        error: None,
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::ClipboardSet { req_id, text } => {
                                    callbacks.on_clipboard_set(&text);
                                    if let Ok(f) = WireFrame::control(&ClientMessage::SystemOpResult {
                                        req_id,
                                        ok: true,
                                        detail: "Clipboard updated on Android device".to_string(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::FsListDrives { req_id } => {
                                    let (drives, shortcuts) = file_mgr.list_drives();
                                    if let Ok(f) = WireFrame::control(&ClientMessage::FsDrivesResult {
                                        req_id,
                                        drives,
                                        shortcuts,
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::FsListDir { req_id, path } => {
                                    let msg = match file_mgr.list_dir(&path) {
                                        Ok((resolved, entries)) => ClientMessage::FsDirResult {
                                            req_id,
                                            path: resolved,
                                            entries,
                                            error: None,
                                        },
                                        Err(e) => ClientMessage::FsDirResult {
                                            req_id,
                                            path,
                                            entries: Vec::new(),
                                            error: Some(e),
                                        },
                                    };
                                    if let Ok(f) = WireFrame::control(&msg) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::FsMkdir { req_id, path } => {
                                    let res = file_mgr.mkdir(&path);
                                    if let Ok(f) = WireFrame::control(&ClientMessage::FsOpResult {
                                        req_id,
                                        ok: res.is_ok(),
                                        error: res.err(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::FsRename { req_id, from, to } => {
                                    let res = file_mgr.rename(&from, &to);
                                    if let Ok(f) = WireFrame::control(&ClientMessage::FsOpResult {
                                        req_id,
                                        ok: res.is_ok(),
                                        error: res.err(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::FsDelete { req_id, path, recursive } => {
                                    let res = file_mgr.delete(&path, recursive);
                                    if let Ok(f) = WireFrame::control(&ClientMessage::FsOpResult {
                                        req_id,
                                        ok: res.is_ok(),
                                        error: res.err(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::FsUploadStart { transfer_id, dir, filename, total_size } => {
                                    if let Err(e) = file_mgr.start_upload(transfer_id, &dir, &filename, total_size) {
                                        if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                                            transfer_id,
                                            error: e,
                                        }) {
                                            let _ = high_tx.try_send(f);
                                        }
                                    }
                                }
                                ServerMessage::FsDownloadStart { transfer_id, path } => {
                                    file_mgr.start_download(transfer_id, path, high_tx.clone());
                                }
                                ServerMessage::FsTransferCancel { transfer_id } => {
                                    file_mgr.cancel_transfer(transfer_id);
                                }
                                ServerMessage::TermOpen { session_id, .. } => {
                                    shell_mgr.open(session_id, high_tx.clone());
                                }
                                ServerMessage::TermResize { .. } => {}
                                ServerMessage::TermClose { session_id } => {
                                    shell_mgr.close(session_id);
                                }
                                ServerMessage::RunScript { job_id, shell, script, timeout_secs } => {
                                    let tx = high_tx.clone();
                                    tokio::spawn(async move {
                                        let res = shell::run_script(job_id, shell, script, timeout_secs).await;
                                        if let Ok(f) = WireFrame::control(&res) {
                                            let _ = tx.send(f).await;
                                        }
                                    });
                                }
                                ServerMessage::ProcList { req_id } => {
                                    if let Ok(f) = WireFrame::control(&ClientMessage::ProcListResult {
                                        req_id,
                                        processes: Vec::new(),
                                        error: Some("Process listing is restricted by Android app sandbox".to_string()),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::SvcList { req_id } => {
                                    if let Ok(f) = WireFrame::control(&ClientMessage::SvcListResult {
                                        req_id,
                                        services: Vec::new(),
                                        error: Some("System service management is not available on non-root Android".to_string()),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::ProcKill { req_id, .. }
                                | ServerMessage::SvcAction { req_id, .. } => {
                                    if let Ok(f) = WireFrame::control(&ClientMessage::SystemOpResult {
                                        req_id,
                                        ok: false,
                                        detail: "Unsupported on non-root Android".to_string(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::PowerAction { req_id, action } => {
                                    let (ok, detail) = match action {
                                        tether_core::PowerCommand::Lock => {
                                            callbacks.on_key_event("shortcut", "lock", "lock");
                                            (true, "Triggered Android lock screen via Accessibility".to_string())
                                        }
                                        _ => (
                                            false,
                                            "Reboot/shutdown requires root or Device Owner privileges on Android".to_string(),
                                        ),
                                    };
                                    if let Ok(f) = WireFrame::control(&ClientMessage::SystemOpResult {
                                        req_id,
                                        ok,
                                        detail,
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::AgentUpdateStart { update_id, .. } => {
                                    if let Ok(f) = WireFrame::control(&ClientMessage::AgentUpdateStatus {
                                        update_id,
                                        stage: "failed".to_string(),
                                        ok: false,
                                        detail: "Install updated tether-android-agent.apk to upgrade Android agent".to_string(),
                                    }) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                                ServerMessage::EnrollIdentity { .. } => {}
                            }
                        }
                        FrameType::FileChunk => {
                            if let Ok((tid, _seq, flags, data)) = WireFrame::parse_file_chunk(&frame.payload) {
                                if let Some(resp) = file_mgr.handle_upload_chunk(tid, flags, data) {
                                    if let Ok(f) = WireFrame::control(&resp) {
                                        let _ = high_tx.try_send(f);
                                    }
                                }
                            }
                        }
                        FrameType::TerminalData => {
                            if let Ok((sid, data)) = WireFrame::parse_terminal_data(&frame.payload) {
                                shell_mgr.send_input(sid, data);
                            }
                        }
                        _ => {}
                    },
                    Ok(None) => break SessionOutcome::Disconnected("Server closed connection".to_string()),
                    Err(e) => break SessionOutcome::Disconnected(e),
                }
            }
        }
    };

    shell_mgr.close_all();
    screen.set_channels(None, None);
    drop(high_tx);
    drop(video_tx);
    let _ = writer_task.await;
    outcome
}

fn dispatch_android_input(cb: &dyn AndroidHostCallbacks, event: RemoteInput) {
    match event {
        RemoteInput::MouseMove { nx, ny } => cb.on_pointer_event("move", nx, ny, 0, 0),
        RemoteInput::MouseDown { nx, ny, button } => {
            let b = match button {
                MouseButtonKind::Left => 0,
                MouseButtonKind::Right => 1,
                MouseButtonKind::Middle => 2,
            };
            cb.on_pointer_event("down", nx, ny, b, 0);
        }
        RemoteInput::MouseUp { nx, ny, button } => {
            let b = match button {
                MouseButtonKind::Left => 0,
                MouseButtonKind::Right => 1,
                MouseButtonKind::Middle => 2,
            };
            cb.on_pointer_event("up", nx, ny, b, 0);
        }
        RemoteInput::MouseWheel { dy, .. } => cb.on_pointer_event("wheel", 0.5, 0.5, 0, dy),
        RemoteInput::KeyDown { code, key } => cb.on_key_event("down", &code, &key),
        RemoteInput::KeyUp { code, key } => cb.on_key_event("up", &code, &key),
        RemoteInput::Text { text } => cb.on_key_event("text", "", &text),
        RemoteInput::Shortcut { name } => cb.on_key_event("shortcut", &name, &name),
    }
}
