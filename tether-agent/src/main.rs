mod clipboard;
mod desktop;
mod files;
mod input;
mod persistence;
mod scripts;
mod system_ops;
mod telemetry;
mod terminal;
mod updater;
#[cfg(windows)]
mod win_service;

#[cfg(feature = "desktop")]
use desktop::capture_primary_thumbnail_jpeg;
use desktop::{start_desktop_capture, ActiveDesktop, DesktopParams};
use files::FileTransferManager;
use input::InputInjector;
use tether_core::{
    build_tls_client_config_for_stamped, connect_mtls, extract_and_verify_config,
    pem_to_single_cert_der, read_frame, sha256_hex, write_frame, ClientMessage, DesktopCodec,
    FrameType, MonitorInfo, ServerMessage, StampedClientConfig, WireFrame,
};
use rustls::ClientConfig;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use terminal::TerminalManager;
use tokio::sync::{mpsc, Notify};
use tokio::time;

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

enum RunMode {
    Info,
    Once,
    Install,
    Uninstall,
    Status,
    #[cfg(windows)]
    Service {
        service_name: Option<String>,
    },
    Daemon {
        background: bool,
        service_worker: bool,
        service_name: Option<String>,
        cleanup_old: Option<std::path::PathBuf>,
    },
}

fn parse_run_mode() -> Result<RunMode, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Ok(RunMode::Daemon {
            background: false,
            service_worker: false,
            service_name: None,
            cleanup_old: None,
        });
    }
    if args.len() == 1 {
        match args[0].as_str() {
            "--info" => return Ok(RunMode::Info),
            "--once" => return Ok(RunMode::Once),
            "--install" => return Ok(RunMode::Install),
            "--uninstall" => return Ok(RunMode::Uninstall),
            "--status" => return Ok(RunMode::Status),
            #[cfg(windows)]
            "--service" => return Ok(RunMode::Service { service_name: None }),
            "--background" => {
                return Ok(RunMode::Daemon {
                    background: true,
                    service_worker: false,
                    service_name: None,
                    cleanup_old: None,
                })
            }
            "-h" | "--help" => {
                println!(
                    "tether-agent v{}\n\n\
                     This agent binary is cryptographically bound to its issuing Tether server.\n\
                     Server address and CA pinning are baked into the executable and cannot be overridden.\n\n\
                     Options:\n\
                       --info        Display embedded server/group/key identity without connecting\n\
                       --once        Connect, complete mTLS handshake + heartbeat once, then exit\n\
                       --install     Install OS auto-start persistence (Windows Service when elevated, or per-user task/service)\n\
                       --uninstall   Remove OS auto-start persistence / Windows Service and installed copy\n\
                       --status      Show whether OS auto-start persistence / Windows Service is installed\n\
                       --background  Run detached with no console window on Windows\n\
                       --help        Show this help message",
                    AGENT_VERSION
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!(
                    "Unsupported argument '{}'. Server address and keys cannot be overridden via CLI.",
                    other
                ));
            }
        }
    }

    #[cfg(windows)]
    if args.len() == 2 && args[0] == "--service" {
        return Ok(RunMode::Service {
            service_name: Some(args[1].clone()),
        });
    }

    // Allow internal daemon/service/self-update flag combinations.
    let mut background = false;
    let mut service_worker = false;
    let mut service_name: Option<String> = None;
    let mut cleanup_old: Option<std::path::PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--background" => {
                background = true;
                i += 1;
            }
            "--service-worker" => {
                service_worker = true;
                background = true;
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with("--") {
                        service_name = Some(next.clone());
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }
            "--cleanup-old" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--cleanup-old requires a file path".to_string())?;
                cleanup_old = Some(std::path::PathBuf::from(p));
                i += 2;
            }
            other => {
                return Err(format!(
                    "Unsupported argument '{}'. Run with --help for supported flags.",
                    other
                ));
            }
        }
    }
    Ok(RunMode::Daemon {
        background,
        service_worker,
        service_name,
        cleanup_old,
    })
}

fn detect_build_target_id() -> &'static str {
    if cfg!(all(windows, target_arch = "aarch64")) {
        "windows-arm64"
    } else if cfg!(all(windows, target_arch = "x86")) {
        "windows-x86"
    } else if cfg!(windows) {
        "windows-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos-x64"
    } else if cfg!(target_os = "macos") {
        "macos-arm64"
    } else if cfg!(target_os = "freebsd") {
        "freebsd-x64"
    } else if cfg!(all(target_os = "linux", target_arch = "arm")) {
        "linux-armv7-musl"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64", target_env = "musl")) {
        "linux-arm64-musl"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64", feature = "desktop")) {
        "linux-arm64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-arm64-headless"
    } else if cfg!(all(target_os = "linux", target_env = "musl")) {
        "linux-x64-musl"
    } else if cfg!(feature = "desktop") {
        "linux-x64"
    } else {
        "linux-x64-headless"
    }
}

fn load_self_config() -> Result<StampedClientConfig, String> {
    let exe_path =
        std::env::current_exe().map_err(|e| format!("Failed to locate current executable: {}", e))?;
    let exe_bytes =
        std::fs::read(&exe_path).map_err(|e| format!("Failed to read executable bytes: {}", e))?;
    extract_and_verify_config(&exe_bytes)
}

fn build_tls_client_config(config: &StampedClientConfig) -> Result<Arc<ClientConfig>, String> {
    build_tls_client_config_for_stamped(config)
}

fn detect_hostname() -> String {
    if let Ok(h) = std::env::var("COMPUTERNAME") {
        if !h.trim().is_empty() {
            return h.trim().to_string();
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.trim().is_empty() {
            return h.trim().to_string();
        }
    }
    #[cfg(unix)]
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown-host".to_string()
}

#[derive(Clone, Debug)]
struct EnrolledIdentity {
    fleet_key_id: String,
    group_id: String,
    client_key_id: String,
    device_name: String,
    client_cert_pem: String,
    client_key_pem: String,
}

fn agent_state_base_dir() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        if win_service::is_running_as_system() || win_service::is_running_from_program_data() {
            return Some(win_service::system_data_base_dir());
        }
        std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("APPDATA"))
            .ok()
            .map(|b| std::path::PathBuf::from(b).join("Tether"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME").ok().map(|h| {
            std::path::PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("Tether")
        })
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let is_root = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|r| r.split_whitespace().next())
                    .map(|u| u == "0")
            })
            .unwrap_or(false);
        if is_root {
            Some(std::path::PathBuf::from("/var/lib/tether"))
        } else {
            std::env::var("HOME")
                .ok()
                .map(|h| std::path::PathBuf::from(h).join(".local/share/tether"))
        }
    }
}

fn set_owner_only_file_perms(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn load_or_create_machine_id() -> Option<String> {
    let base = agent_state_base_dir()?;
    let id_path = base.join("machine_id");
    if let Ok(existing) = std::fs::read_to_string(&id_path) {
        let clean = existing.trim();
        if clean.len() >= 16 && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Some(clean.to_string());
        }
    }
    let _ = std::fs::create_dir_all(&base);
    let mut bytes = [0u8; 16];
    let rng = ring::rand::SystemRandom::new();
    if ring::rand::SecureRandom::fill(&rng, &mut bytes).is_err() {
        return None;
    }
    let generated = hex::encode(bytes);
    if std::fs::write(&id_path, &generated).is_ok() {
        set_owner_only_file_perms(&id_path);
    }
    Some(generated)
}

fn enrolled_identity_path(fleet_key_id: &str) -> Option<std::path::PathBuf> {
    let base = agent_state_base_dir()?;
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
    Some(base.join("identities").join(format!("{}.json", short)))
}

fn load_enrolled_identity(fleet_key_id: &str, group_id: &str) -> Option<EnrolledIdentity> {
    let path = enrolled_identity_path(fleet_key_id)?;
    let raw = std::fs::read_to_string(&path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let stored_fleet = val.get("fleet_key_id")?.as_str()?;
    let stored_group = val.get("group_id")?.as_str()?;
    if stored_fleet != fleet_key_id || stored_group != group_id {
        return None;
    }
    Some(EnrolledIdentity {
        fleet_key_id: stored_fleet.to_string(),
        group_id: stored_group.to_string(),
        client_key_id: val.get("client_key_id")?.as_str()?.to_string(),
        device_name: val.get("device_name")?.as_str()?.to_string(),
        client_cert_pem: val.get("client_cert_pem")?.as_str()?.to_string(),
        client_key_pem: val.get("client_key_pem")?.as_str()?.to_string(),
    })
}

fn save_enrolled_identity(id: &EnrolledIdentity) -> Result<(), String> {
    let path = enrolled_identity_path(&id.fleet_key_id)
        .ok_or_else(|| "Could not determine local identity storage directory".to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create identity directory: {}", e))?;
    }
    let payload = serde_json::json!({
        "fleet_key_id": id.fleet_key_id,
        "group_id": id.group_id,
        "client_key_id": id.client_key_id,
        "device_name": id.device_name,
        "client_cert_pem": id.client_cert_pem,
        "client_key_pem": id.client_key_pem,
    })
    .to_string();
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, payload.as_bytes())
        .map_err(|e| format!("Failed to write enrolled identity: {}", e))?;
    set_owner_only_file_perms(&tmp);
    let _ = std::fs::remove_file(&path);
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("Failed to finalize enrolled identity: {}", e))?;
    set_owner_only_file_perms(&path);
    Ok(())
}

fn remove_enrolled_identity(fleet_key_id: &str) {
    if let Some(path) = enrolled_identity_path(fleet_key_id) {
        let _ = std::fs::remove_file(path);
    }
}

enum SessionOutcome {
    CompletedOnce,
    Enrolled(EnrolledIdentity),
    Revoked(String),
    UpdatedRestart,
    Disconnected(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    config: &StampedClientConfig,
    fleet_key_id: &str,
    persistence_key_id: &str,
    active_service_name: Option<&str>,
    connect_addr: &str,
    tls_cfg: Arc<ClientConfig>,
    start_instant: Instant,
    once: bool,
    background: bool,
    service_worker: bool,
) -> SessionOutcome {
    let tunnel = match connect_mtls(
        connect_addr,
        &config.server_sni,
        tls_cfg,
        Duration::from_secs(10),
        Duration::from_secs(10),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return SessionOutcome::Disconnected(e),
    };
    let (mut reader, mut writer) = tunnel.into_split();

    // Send Hello frame immediately after mTLS 1.3 handshake succeeds.
    let hello = ClientMessage::Hello {
        hostname: detect_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: AGENT_VERSION.to_string(),
        desktop_codec: config.desktop_codec,
        persistence_installed: persistence::is_installed_with_service(
            persistence_key_id,
            active_service_name,
        ),
        target_id: Some(detect_build_target_id().to_string()),
        machine_id: load_or_create_machine_id(),
    };
    let hello_frame = match WireFrame::control(&hello) {
        Ok(f) => f,
        Err(e) => return SessionOutcome::Disconnected(e),
    };
    if let Err(e) = write_frame(&mut writer, &hello_frame).await {
        return SessionOutcome::Disconnected(format!("Failed to send hello: {}", e));
    }

    let (heartbeat_interval_secs, initial_thumb_interval_secs) =
        match time::timeout(Duration::from_secs(10), read_frame(&mut reader)).await {
            Ok(Ok(Some(frame))) if frame.frame_type == FrameType::ControlJson => {
                match serde_json::from_slice::<ServerMessage>(&frame.payload) {
                    Ok(ServerMessage::Welcome {
                        client_key_id,
                        group_name,
                        heartbeat_interval_secs,
                        thumbnail_interval_secs,
                        ..
                    }) => {
                        println!(
                            "Authenticated with server {} (group='{}', key='{}', codec='{}', heartbeat={}s, thumb={}s)",
                            connect_addr,
                            group_name,
                            client_key_id,
                            config.desktop_codec.as_str(),
                            heartbeat_interval_secs,
                            thumbnail_interval_secs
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
                    Ok(ServerMessage::EnrollIdentity {
                        client_key_id,
                        device_name,
                        client_cert_pem,
                        client_key_pem,
                    }) => {
                        return SessionOutcome::Enrolled(EnrolledIdentity {
                            fleet_key_id: fleet_key_id.to_string(),
                            group_id: config.group_id.clone(),
                            client_key_id,
                            device_name,
                            client_cert_pem,
                            client_key_pem,
                        });
                    }
                    Ok(ServerMessage::Revoked { reason }) => {
                        return SessionOutcome::Revoked(reason);
                    }
                    Ok(other) => {
                        return SessionOutcome::Disconnected(format!(
                            "Unexpected initial server message: {:?}",
                            other
                        ));
                    }
                    Err(e) => {
                        return SessionOutcome::Disconnected(format!(
                            "Malformed server welcome: {}",
                            e
                        ));
                    }
                }
            }
            Ok(Ok(Some(_))) => {
                return SessionOutcome::Disconnected(
                    "Unexpected binary frame before welcome".to_string(),
                );
            }
            Ok(Ok(None)) => {
                return SessionOutcome::Disconnected(
                    "Server closed connection after handshake (key may be revoked/unknown)"
                        .to_string(),
                );
            }
            Ok(Err(e)) => {
                return SessionOutcome::Disconnected(format!(
                    "Server closed connection after handshake: {}",
                    e
                ));
            }
            Err(_) => {
                return SessionOutcome::Disconnected(
                    "Timed out waiting for server welcome".to_string(),
                );
            }
        };

    if once {
        let telem = tokio::task::spawn_blocking(|| {
            let mut c = telemetry::TelemetryCollector::new();
            c.sample()
        })
        .await
        .ok();
        let hb = ClientMessage::Heartbeat {
            uptime_secs: start_instant.elapsed().as_secs(),
            telemetry: telem,
        };
        if let Ok(f) = WireFrame::control(&hb) {
            if let Err(e) = write_frame(&mut writer, &f).await {
                return SessionOutcome::Disconnected(e);
            }
        }
        return match time::timeout(Duration::from_secs(10), read_frame(&mut reader)).await {
            Ok(Ok(Some(frame))) if frame.frame_type == FrameType::ControlJson => {
                match serde_json::from_slice::<ServerMessage>(&frame.payload) {
                    Ok(ServerMessage::HeartbeatAck { .. }) => SessionOutcome::CompletedOnce,
                    Ok(ServerMessage::Revoked { reason }) => SessionOutcome::Revoked(reason),
                    Ok(other) => SessionOutcome::Disconnected(format!(
                        "Unexpected heartbeat response: {:?}",
                        other
                    )),
                    Err(e) => SessionOutcome::Disconnected(format!("Bad ack JSON: {}", e)),
                }
            }
            Ok(Ok(None)) => SessionOutcome::Disconnected("Server closed connection".to_string()),
            Ok(Ok(Some(_))) => {
                SessionOutcome::Disconnected("Unexpected frame during --once".to_string())
            }
            Ok(Err(e)) => SessionOutcome::Disconnected(e),
            Err(_) => SessionOutcome::Disconnected("Timed out waiting for heartbeat ack".to_string()),
        };
    }

    // Spawn dedicated writer task with high-priority (control/terminal/file/heartbeat)
    // and low-priority (droppable desktop video, shallow queue for minimum latency) queues
    // so input & terminal never stall and video never builds up seconds of bufferbloat.
    let (high_tx, mut high_rx) = mpsc::channel::<WireFrame>(256);
    let (video_tx, mut video_rx) = mpsc::channel::<WireFrame>(4);

    let writer_handle = tokio::spawn(async move {
        loop {
            let next_frame = tokio::select! {
                biased;
                maybe_high = high_rx.recv() => {
                    match maybe_high {
                        Some(f) => f,
                        None => break,
                    }
                }
                maybe_video = video_rx.recv() => {
                    match maybe_video {
                        Some(f) => f,
                        None => continue,
                    }
                }
            };
            if write_frame(&mut writer, &next_frame).await.is_err() {
                break;
            }
        }
    });

    // Heartbeat + system telemetry sender task (fires immediately after connect, then every interval)
    let hb_tx = high_tx.clone();
    let hb_handle = tokio::spawn(async move {
        let collector = Arc::new(Mutex::new(telemetry::TelemetryCollector::new()));
        let mut interval = time::interval(Duration::from_secs(heartbeat_interval_secs));
        loop {
            interval.tick().await;
            let coll_clone = Arc::clone(&collector);
            let telem = tokio::task::spawn_blocking(move || {
                coll_clone.lock().ok().map(|mut c| c.sample())
            })
            .await
            .ok()
            .flatten();
            let hb = ClientMessage::Heartbeat {
                uptime_secs: start_instant.elapsed().as_secs(),
                telemetry: telem,
            };
            if let Ok(f) = WireFrame::control(&hb) {
                if hb_tx.send(f).await.is_err() {
                    break;
                }
            }
        }
    });

    // Background JPEG thumbnail capture task (refreshes at server-configured interval,
    // paused automatically while an interactive Remote Desktop stream is active so it
    // never competes for GDI capture locks or video bandwidth).
    let thumb_interval = Arc::new(AtomicU64::new(initial_thumb_interval_secs));
    let thumb_notify = Arc::new(Notify::new());
    let desktop_streaming_active = Arc::new(AtomicBool::new(false));
    #[cfg(feature = "desktop")]
    let thumb_handle = {
        let thumb_interval_task = Arc::clone(&thumb_interval);
        let thumb_notify_task = Arc::clone(&thumb_notify);
        let thumb_streaming_active = Arc::clone(&desktop_streaming_active);
        let thumb_video_tx = video_tx.clone();
        tokio::spawn(async move {
            loop {
                let secs = thumb_interval_task.load(Ordering::SeqCst);
                if secs == 0 {
                    thumb_notify_task.notified().await;
                    continue;
                }
                if !thumb_streaming_active.load(Ordering::SeqCst) {
                    let captured =
                        tokio::task::spawn_blocking(|| capture_primary_thumbnail_jpeg(480, 62))
                            .await
                            .ok()
                            .and_then(|r| r.ok());
                    if let Some(jpeg_bytes) = captured {
                        if !thumb_streaming_active.load(Ordering::SeqCst) {
                            let frame = WireFrame {
                                frame_type: FrameType::Thumbnail,
                                payload: jpeg_bytes,
                            };
                            if thumb_video_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let wait_secs = thumb_interval_task.load(Ordering::SeqCst);
                if wait_secs == 0 {
                    continue;
                }
                tokio::select! {
                    _ = time::sleep(Duration::from_secs(wait_secs.clamp(2, 300))) => {}
                    _ = thumb_notify_task.notified() => {}
                }
            }
        })
    };
    #[cfg(not(feature = "desktop"))]
    let thumb_handle = tokio::spawn(async {});

    let active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>> = Arc::new(Mutex::new(None));
    let mut active_desktop: Option<ActiveDesktop> = None;
    let mut input_injector: Option<InputInjector> = None;
    let mut file_mgr = FileTransferManager::new();
    let mut term_mgr = TerminalManager::new();
    let mut agent_updater = updater::AgentUpdater::new();

    let outcome = loop {
        match read_frame(&mut reader).await {
            Ok(Some(frame)) => match frame.frame_type {
                FrameType::ControlJson => {
                    let msg: ServerMessage = match serde_json::from_slice(&frame.payload) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    match msg {
                        ServerMessage::Revoked { reason } => {
                            break SessionOutcome::Revoked(reason);
                        }
                        ServerMessage::ThumbnailConfig { interval_secs } => {
                            let clamped = if interval_secs == 0 {
                                0
                            } else {
                                interval_secs.clamp(2, 300)
                            };
                            thumb_interval.store(clamped, Ordering::SeqCst);
                            thumb_notify.notify_one();
                        }
                        ServerMessage::SetPersistence { enabled } => {
                            let res = if enabled {
                                persistence::install_self(persistence_key_id, &config.device_name)
                            } else {
                                persistence::uninstall_self_with_options(
                                    persistence_key_id,
                                    active_service_name,
                                    !service_worker,
                                )
                            };
                            let (installed, detail) = match res {
                                Ok(msg) => (
                                    persistence::is_installed_with_service(
                                        persistence_key_id,
                                        active_service_name,
                                    ),
                                    msg,
                                ),
                                Err(err) => (
                                    persistence::is_installed_with_service(
                                        persistence_key_id,
                                        active_service_name,
                                    ),
                                    format!("Error: {}", err),
                                ),
                            };
                            if let Ok(f) = WireFrame::control(&ClientMessage::PersistenceStatus {
                                installed,
                                detail,
                            }) {
                                let _ = high_tx.send(f).await;
                            }
                        }
                        ServerMessage::HeartbeatAck { .. }
                        | ServerMessage::Welcome { .. }
                        | ServerMessage::Error { .. } => {}
                        ServerMessage::DesktopStart {
                            session_id,
                            monitor_index,
                            codec,
                            quality,
                            fps,
                            max_width,
                        } => {
                            if let Some(prev) = active_desktop.take() {
                                prev.stop();
                            }
                            if input_injector.is_none() {
                                input_injector =
                                    Some(InputInjector::spawn(Arc::clone(&active_monitor_bounds)));
                            }
                            let chosen_codec = match codec {
                                DesktopCodec::Auto => match config.desktop_codec {
                                    DesktopCodec::H264 => DesktopCodec::H264,
                                    _ => DesktopCodec::JpegTiles,
                                },
                                other => other,
                            };
                            let params = DesktopParams {
                                monitor_index,
                                codec: chosen_codec,
                                quality: quality.clamp(30, 95),
                                fps: fps.clamp(2, 60),
                                max_width: desktop::normalize_max_width(
                                    max_width.unwrap_or(desktop::DEFAULT_MAX_WIDTH),
                                ),
                                force_keyframe: true,
                            };
                            active_desktop = Some(start_desktop_capture(
                                session_id,
                                params,
                                high_tx.clone(),
                                video_tx.clone(),
                                Arc::clone(&active_monitor_bounds),
                                Arc::clone(&desktop_streaming_active),
                            ));
                        }
                        ServerMessage::DesktopUpdate {
                            session_id,
                            monitor_index,
                            codec,
                            quality,
                            fps,
                            max_width,
                        } => {
                            if let Some(ref d) = active_desktop {
                                if d.session_id == session_id {
                                    d.update(monitor_index, codec, quality, fps, max_width);
                                }
                            }
                        }
                        ServerMessage::DesktopRequestKeyframe { session_id } => {
                            if let Some(ref d) = active_desktop {
                                if d.session_id == session_id {
                                    d.request_keyframe();
                                }
                            }
                        }
                        ServerMessage::DesktopStop { session_id } => {
                            if active_desktop
                                .as_ref()
                                .map(|d| d.session_id == session_id)
                                .unwrap_or(false)
                            {
                                if let Some(prev) = active_desktop.take() {
                                    prev.stop();
                                }
                            }
                        }
                        ServerMessage::DesktopListMonitors { session_id } => {
                            let tx = high_tx.clone();
                            let default_codec = config.desktop_codec;
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(desktop::enumerate_monitors)
                                    .await
                                    .unwrap_or_else(|e| Err(format!("Monitor scan failed: {}", e)));
                                let msg = match res {
                                    Ok(monitors) => ClientMessage::DesktopMonitors {
                                        session_id,
                                        monitors,
                                        active_monitor: 0,
                                        active_codec: default_codec,
                                    },
                                    Err(e) => ClientMessage::DesktopError {
                                        session_id,
                                        error: e,
                                    },
                                };
                                if let Ok(f) = WireFrame::control(&msg) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::ClipboardGet { req_id } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(clipboard::get_clipboard_text)
                                    .await
                                    .unwrap_or_else(|e| Err(format!("Clipboard task failed: {}", e)));
                                let msg = match res {
                                    Ok(text) => ClientMessage::ClipboardData {
                                        req_id,
                                        text,
                                        error: None,
                                    },
                                    Err(e) => ClientMessage::ClipboardData {
                                        req_id,
                                        text: String::new(),
                                        error: Some(e),
                                    },
                                };
                                if let Ok(f) = WireFrame::control(&msg) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::ClipboardSet { req_id, text } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    clipboard::set_clipboard_text(&text)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("Clipboard task failed: {}", e)));
                                let msg = match res {
                                    Ok(()) => ClientMessage::ClipboardData {
                                        req_id,
                                        text: String::new(),
                                        error: None,
                                    },
                                    Err(e) => ClientMessage::ClipboardData {
                                        req_id,
                                        text: String::new(),
                                        error: Some(e),
                                    },
                                };
                                if let Ok(f) = WireFrame::control(&msg) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::InputEvent { session_id, event } => {
                            if active_desktop
                                .as_ref()
                                .map(|d| d.session_id == session_id)
                                .unwrap_or(false)
                            {
                                if let Some(ref inj) = input_injector {
                                    inj.inject(event);
                                }
                            }
                        }
                        ServerMessage::FsListDrives { req_id } => {
                            let (drives, shortcuts) = file_mgr.list_drives();
                            if let Ok(f) = WireFrame::control(&ClientMessage::FsDrivesResult {
                                req_id,
                                drives,
                                shortcuts,
                            }) {
                                let _ = high_tx.send(f).await;
                            }
                        }
                        ServerMessage::FsListDir { req_id, path } => {
                            let resp = match file_mgr.list_dir(&path) {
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
                            if let Ok(f) = WireFrame::control(&resp) {
                                let _ = high_tx.send(f).await;
                            }
                        }
                        ServerMessage::FsMkdir { req_id, path } => {
                            let res = file_mgr.mkdir(&path);
                            send_fs_op_result(&high_tx, req_id, res).await;
                        }
                        ServerMessage::FsRename { req_id, from, to } => {
                            let res = file_mgr.rename(&from, &to);
                            send_fs_op_result(&high_tx, req_id, res).await;
                        }
                        ServerMessage::FsDelete {
                            req_id,
                            path,
                            recursive,
                        } => {
                            let res = file_mgr.delete(&path, recursive);
                            send_fs_op_result(&high_tx, req_id, res).await;
                        }
                        ServerMessage::FsDownloadStart { transfer_id, path } => {
                            file_mgr.start_download(transfer_id, path, high_tx.clone());
                        }
                        ServerMessage::FsUploadStart {
                            transfer_id,
                            dir,
                            filename,
                            total_size,
                        } => {
                            if let Err(e) =
                                file_mgr.start_upload(transfer_id, &dir, &filename, total_size)
                            {
                                if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                                    transfer_id,
                                    error: e,
                                }) {
                                    let _ = high_tx.send(f).await;
                                }
                            }
                        }
                        ServerMessage::FsTransferCancel { transfer_id } => {
                            file_mgr.cancel(transfer_id);
                        }
                        ServerMessage::TermOpen {
                            session_id,
                            shell,
                            cols,
                            rows,
                        } => match term_mgr.open(session_id, shell, cols, rows, high_tx.clone()) {
                            Ok(actual_shell) => {
                                if let Ok(f) = WireFrame::control(&ClientMessage::TermOpened {
                                    session_id,
                                    shell: actual_shell,
                                }) {
                                    let _ = high_tx.send(f).await;
                                }
                            }
                            Err(e) => {
                                if let Ok(f) = WireFrame::control(&ClientMessage::TermError {
                                    session_id,
                                    error: e,
                                }) {
                                    let _ = high_tx.send(f).await;
                                }
                            }
                        },
                        ServerMessage::TermResize {
                            session_id,
                            cols,
                            rows,
                        } => {
                            let _ = term_mgr.resize(session_id, cols, rows);
                        }
                        ServerMessage::TermClose { session_id } => {
                            term_mgr.close(session_id);
                        }
                        ServerMessage::ProcList { req_id } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let procs =
                                    tokio::task::spawn_blocking(system_ops::list_processes)
                                        .await
                                        .unwrap_or_default();
                                if let Ok(f) = WireFrame::control(&ClientMessage::ProcListResult {
                                    req_id,
                                    processes: procs,
                                    error: None,
                                }) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::ProcKill { req_id, pid } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    system_ops::kill_process(pid)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("Task join error: {}", e)));
                                let (ok, detail) = match res {
                                    Ok(d) => (true, d),
                                    Err(e) => (false, e),
                                };
                                if let Ok(f) = WireFrame::control(&ClientMessage::SystemOpResult {
                                    req_id,
                                    ok,
                                    detail,
                                }) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::SvcList { req_id } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(system_ops::list_services)
                                    .await
                                    .unwrap_or_else(|e| Err(format!("Task join error: {}", e)));
                                let msg = match res {
                                    Ok(services) => ClientMessage::SvcListResult {
                                        req_id,
                                        services,
                                        error: None,
                                    },
                                    Err(e) => ClientMessage::SvcListResult {
                                        req_id,
                                        services: Vec::new(),
                                        error: Some(e),
                                    },
                                };
                                if let Ok(f) = WireFrame::control(&msg) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::SvcAction {
                            req_id,
                            name,
                            action,
                        } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    system_ops::control_service(&name, action)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("Task join error: {}", e)));
                                let (ok, detail) = match res {
                                    Ok(d) => (true, d),
                                    Err(e) => (false, e),
                                };
                                if let Ok(f) = WireFrame::control(&ClientMessage::SystemOpResult {
                                    req_id,
                                    ok,
                                    detail,
                                }) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::PowerAction { req_id, action } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    system_ops::execute_power_action(action)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("Task join error: {}", e)));
                                let (ok, detail) = match res {
                                    Ok(d) => (true, d),
                                    Err(e) => (false, e),
                                };
                                if let Ok(f) = WireFrame::control(&ClientMessage::SystemOpResult {
                                    req_id,
                                    ok,
                                    detail,
                                }) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::RunScript {
                            job_id,
                            shell,
                            script,
                            timeout_secs,
                        } => {
                            let tx = high_tx.clone();
                            tokio::spawn(async move {
                                let out = tokio::task::spawn_blocking(move || {
                                    scripts::execute_script_blocking(shell, &script, timeout_secs)
                                })
                                .await
                                .unwrap_or_else(|e| scripts::ScriptExecOutput {
                                    exit_code: None,
                                    stdout: String::new(),
                                    stderr: format!("Script execution task failed: {}", e),
                                    duration_ms: 0,
                                    timed_out: false,
                                });
                                if let Ok(f) = WireFrame::control(&ClientMessage::ScriptResult {
                                    job_id,
                                    exit_code: out.exit_code,
                                    stdout: out.stdout,
                                    stderr: out.stderr,
                                    duration_ms: out.duration_ms,
                                    timed_out: out.timed_out,
                                }) {
                                    let _ = tx.send(f).await;
                                }
                            });
                        }
                        ServerMessage::AgentUpdateStart {
                            update_id,
                            target_version,
                            total_size,
                            sha256,
                        } => {
                            let msg = match agent_updater.start(
                                update_id,
                                target_version.clone(),
                                total_size,
                                sha256,
                            ) {
                                Ok(()) => ClientMessage::AgentUpdateStatus {
                                    update_id,
                                    stage: "downloading".to_string(),
                                    ok: true,
                                    detail: format!(
                                        "Receiving agent v{} ({} bytes)",
                                        target_version, total_size
                                    ),
                                },
                                Err(e) => ClientMessage::AgentUpdateStatus {
                                    update_id,
                                    stage: "error".to_string(),
                                    ok: false,
                                    detail: e,
                                },
                            };
                            if let Ok(f) = WireFrame::control(&msg) {
                                let _ = high_tx.send(f).await;
                            }
                        }
                        ServerMessage::EnrollIdentity { .. } => {}
                    }
                }
                FrameType::UpdateChunk => {
                    if let Ok((update_id, _seq, flags, bytes)) =
                        WireFrame::parse_update_chunk(&frame.payload)
                    {
                        match agent_updater.handle_chunk(update_id, flags, bytes, config) {
                            Ok(Some((uid, staged_path, target_ver))) => {
                                if let Ok(f) =
                                    WireFrame::control(&ClientMessage::AgentUpdateStatus {
                                        update_id: uid,
                                        stage: "applying".to_string(),
                                        ok: true,
                                        detail: format!(
                                            "Verified signature & SHA-256 for v{}; applying swap",
                                            target_ver
                                        ),
                                    })
                                {
                                    let _ = high_tx.send(f).await;
                                }
                                match updater::apply_and_spawn_update(
                                    &staged_path,
                                    &config.client_key_id,
                                    background,
                                    service_worker,
                                ) {
                                    Ok(()) => {
                                        if let Ok(f) = WireFrame::control(
                                            &ClientMessage::AgentUpdateStatus {
                                                update_id: uid,
                                                stage: "restarting".to_string(),
                                                ok: true,
                                                detail: format!(
                                                    "Spawned updated agent v{}; exiting old process",
                                                    target_ver
                                                ),
                                            },
                                        ) {
                                            let _ = high_tx.send(f).await;
                                        }
                                        time::sleep(Duration::from_millis(250)).await;
                                        break SessionOutcome::UpdatedRestart;
                                    }
                                    Err(e) => {
                                        let _ = std::fs::remove_file(&staged_path);
                                        if let Ok(f) = WireFrame::control(
                                            &ClientMessage::AgentUpdateStatus {
                                                update_id: uid,
                                                stage: "error".to_string(),
                                                ok: false,
                                                detail: e,
                                            },
                                        ) {
                                            let _ = high_tx.send(f).await;
                                        }
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                if let Ok(f) =
                                    WireFrame::control(&ClientMessage::AgentUpdateStatus {
                                        update_id,
                                        stage: "error".to_string(),
                                        ok: false,
                                        detail: e,
                                    })
                                {
                                    let _ = high_tx.send(f).await;
                                }
                            }
                        }
                    }
                }
                FrameType::TerminalData => {
                    if let Ok((session_id, bytes)) = WireFrame::parse_terminal_data(&frame.payload)
                    {
                        let _ = term_mgr.write_input(session_id, bytes);
                    }
                }
                FrameType::FileChunk => {
                    if let Ok((transfer_id, _seq, flags, bytes)) =
                        WireFrame::parse_file_chunk(&frame.payload)
                    {
                        match file_mgr.handle_upload_chunk(transfer_id, flags, bytes) {
                            Ok(Some((written, sha256))) => {
                                if let Ok(f) =
                                    WireFrame::control(&ClientMessage::FsTransferComplete {
                                        transfer_id,
                                        bytes: written,
                                        sha256,
                                    })
                                {
                                    let _ = high_tx.send(f).await;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                                    transfer_id,
                                    error: e,
                                }) {
                                    let _ = high_tx.send(f).await;
                                }
                            }
                        }
                    }
                }
                FrameType::DesktopFrame | FrameType::Thumbnail => {}
            },
            Ok(None) => break SessionOutcome::Disconnected("Server closed connection".to_string()),
            Err(e) => break SessionOutcome::Disconnected(e),
        }
    };

    if let Some(d) = active_desktop.take() {
        d.stop();
    }
    term_mgr.close_all();
    file_mgr.cancel_all();
    hb_handle.abort();
    thumb_handle.abort();
    drop(high_tx);
    drop(video_tx);
    let _ = writer_handle.await;

    outcome
}

async fn send_fs_op_result(tx: &mpsc::Sender<WireFrame>, req_id: u32, res: Result<(), String>) {
    let msg = match res {
        Ok(()) => ClientMessage::FsOpResult {
            req_id,
            ok: true,
            error: None,
        },
        Err(e) => ClientMessage::FsOpResult {
            req_id,
            ok: false,
            error: Some(e),
        },
    };
    if let Ok(f) = WireFrame::control(&msg) {
        let _ = tx.send(f).await;
    }
}

fn main() {
    let mode = match parse_run_mode() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    let stamped_config = match load_self_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Fatal: {}", e);
            std::process::exit(1);
        }
    };

    #[cfg(windows)]
    if let RunMode::Service { service_name } = mode {
        if let Err(e) =
            win_service::run_windows_service(&stamped_config.client_key_id, service_name)
        {
            eprintln!("Windows Service error: {}", e);
            std::process::exit(1);
        }
        return;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Fatal runtime initialization error: {}", e);
            std::process::exit(1);
        }
    };
    rt.block_on(run_agent_async(mode, stamped_config));
}

async fn run_agent_async(mode: RunMode, stamped_config: StampedClientConfig) {
    let fleet_key_id = stamped_config.client_key_id.clone();
    let persistence_key_id = stamped_config.client_key_id.clone();
    let mut config = stamped_config.clone();
    let mut enrolled_locally = false;
    if stamped_config.use_hostname {
        if let Some(enrolled) =
            load_enrolled_identity(&stamped_config.client_key_id, &stamped_config.group_id)
        {
            config.client_key_id = enrolled.client_key_id;
            config.device_name = enrolled.device_name;
            config.client_cert_pem = enrolled.client_cert_pem;
            config.client_key_pem = enrolled.client_key_pem;
            enrolled_locally = true;
        }
    }

    let ca_fingerprint = pem_to_single_cert_der(&config.ca_cert_pem)
        .map(|d| sha256_hex(d.as_ref()))
        .unwrap_or_else(|_| "invalid".to_string());
    let client_fingerprint = pem_to_single_cert_der(&config.client_cert_pem)
        .map(|d| sha256_hex(d.as_ref()))
        .unwrap_or_else(|_| "invalid".to_string());

    let install_display_name = if stamped_config.use_hostname && !enrolled_locally {
        detect_hostname()
    } else {
        config.device_name.clone()
    };

    if matches!(mode, RunMode::Info) {
        println!("Tether Agent v{}", AGENT_VERSION);
        println!("  Device Name:       {}", config.device_name);
        if stamped_config.use_hostname {
            println!(
                "  Enrollment Mode:   Fleet Installer (Auto-Hostname; {})",
                if enrolled_locally {
                    "enrolled on this machine"
                } else {
                    "will enroll using computer name on first connect"
                }
            );
        }
        println!("  Key Label:         {}", config.label);
        println!("  Client Key ID:     {}", config.client_key_id);
        println!("  Key Group:         {} ({})", config.group_name, config.group_id);
        println!("  Desktop Codec:     {}", config.desktop_codec.as_str());
        println!("  Auto-Persist:      {}", config.auto_persist);
        println!(
            "  Persistence State: {}",
            if persistence::is_installed(&persistence_key_id) {
                "installed"
            } else {
                "not installed"
            }
        );
        println!("  Pinned Server:     {}", config.server_addr);
        if let Some(ref fb) = config.fallback_server_addr {
            println!("  Fallback Server:   {}", fb);
        }
        println!("  Pinned Server SNI: {}", config.server_sni);
        println!("  Server CA SHA-256: {}", ca_fingerprint);
        println!("  Client Cert SHA256:{}", client_fingerprint);
        return;
    }

    if matches!(mode, RunMode::Install) {
        match persistence::install_self(&persistence_key_id, &install_display_name) {
            Ok(msg) => {
                println!("{}", msg);
                return;
            }
            Err(e) => {
                eprintln!("Persistence install failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    if matches!(mode, RunMode::Uninstall) {
        if stamped_config.use_hostname {
            remove_enrolled_identity(&fleet_key_id);
        }
        match persistence::uninstall_self(&persistence_key_id) {
            Ok(msg) => {
                println!("{}", msg);
                return;
            }
            Err(e) => {
                eprintln!("Persistence uninstall failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    if matches!(mode, RunMode::Status) {
        let installed = persistence::is_installed(&persistence_key_id);
        let name = persistence::task_or_unit_name(&persistence_key_id);
        let path = persistence::install_target_path(&persistence_key_id)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        println!("Persistence: {}", if installed { "installed" } else { "not installed" });
        #[cfg(windows)]
        {
            let svc = win_service::service_name(&persistence_key_id);
            let svc_installed = win_service::is_service_installed_by_name(&svc);
            println!(
                "Win Service: {} ({})",
                svc,
                if svc_installed { "installed (LocalSystem)" } else { "not installed" }
            );
        }
        println!("Task/Unit:   {}", name);
        println!("Install Path:{}", path);
        return;
    }

    let (is_background, service_worker, active_service_name, cleanup_old_present) = match &mode {
        RunMode::Daemon {
            background,
            service_worker,
            service_name,
            cleanup_old,
        } => (
            *background,
            *service_worker,
            service_name.clone(),
            cleanup_old.is_some(),
        ),
        _ => (false, false, None, false),
    };
    #[cfg(not(windows))]
    let _ = cleanup_old_present;

    if let RunMode::Daemon {
        cleanup_old: Some(ref old_path),
        ..
    } = mode
    {
        let p = old_path.clone();
        std::thread::spawn(move || updater::cleanup_old_binary(&p));
    }
    if is_background {
        persistence::detach_console_if_windows();
    }

    if matches!(mode, RunMode::Daemon { .. })
        && config.auto_persist
        && !service_worker
        && !persistence::is_installed_with_service(
            &persistence_key_id,
            active_service_name.as_deref(),
        )
    {
        #[cfg(windows)]
        {
            let is_interactive_launch = !is_background && !cleanup_old_present;
            if win_service::is_elevated() {
                match persistence::install_self(&persistence_key_id, &install_display_name) {
                    Ok(msg) => {
                        println!("Auto-installed Windows Service: {}", msg);
                        println!("Tether Windows Service is now running in the background.");
                        return;
                    }
                    Err(e) => eprintln!("Warning: auto-install Windows Service failed: {}", e),
                }
            } else if is_interactive_launch {
                match win_service::prompt_uac_install_service() {
                    Ok(true) => {
                        println!(
                            "Installed and started Tether Windows Service via UAC. Exiting launcher."
                        );
                        return;
                    }
                    Ok(false) => {
                        println!(
                            "UAC elevation declined or unavailable; installing per-user persistence instead."
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "Warning: UAC elevation prompt failed ({}); installing per-user persistence instead.",
                            e
                        );
                    }
                }
                match persistence::install_self(&persistence_key_id, &install_display_name) {
                    Ok(msg) => println!("Auto-installed persistence: {}", msg),
                    Err(e) => eprintln!("Warning: auto-install persistence failed: {}", e),
                }
            } else {
                match persistence::install_self(&persistence_key_id, &install_display_name) {
                    Ok(msg) => println!("Auto-installed persistence: {}", msg),
                    Err(e) => eprintln!("Warning: auto-install persistence failed: {}", e),
                }
            }
        }
        #[cfg(not(windows))]
        match persistence::install_self(&persistence_key_id, &install_display_name) {
            Ok(msg) => println!("Auto-installed persistence: {}", msg),
            Err(e) => eprintln!("Warning: auto-install persistence failed: {}", e),
        }
    }

    // If a Windows Service for this key is already installed and the user interactively
    // double-clicked the Auto-Persist installer again, avoid running a duplicate competing instance.
    #[cfg(windows)]
    if matches!(mode, RunMode::Daemon { .. })
        && config.auto_persist
        && !service_worker
        && !is_background
        && !cleanup_old_present
        && win_service::is_service_installed(&persistence_key_id)
    {
        println!(
            "Tether Windows Service '{}' is already installed.",
            win_service::service_name(&persistence_key_id)
        );
        return;
    }

    let mut tls_cfg = match build_tls_client_config(&config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Fatal TLS configuration error: {}", e);
            std::process::exit(1);
        }
    };

    println!(
        "Tether Agent v{} starting (device='{}', group='{}', key='{}', codec='{}', server='{}')",
        AGENT_VERSION,
        config.device_name,
        config.group_name,
        config.client_key_id,
        config.desktop_codec.as_str(),
        config.server_addr
    );

    let mut endpoints = vec![config.server_addr.clone()];
    if let Some(ref fb) = config.fallback_server_addr {
        let trimmed = fb.trim();
        if !trimmed.is_empty() && trimmed != config.server_addr {
            endpoints.push(trimmed.to_string());
        }
    }

    let start = Instant::now();
    if matches!(mode, RunMode::Once) {
        let mut last_err = String::new();
        for addr in &endpoints {
            for _attempt in 0..2 {
                match run_session(
                    &config,
                    &fleet_key_id,
                    &persistence_key_id,
                    active_service_name.as_deref(),
                    addr,
                    Arc::clone(&tls_cfg),
                    start,
                    true,
                    false,
                    false,
                )
                .await
                {
                    SessionOutcome::CompletedOnce => {
                        println!("Single mTLS session and heartbeat succeeded via {}.", addr);
                        return;
                    }
                    SessionOutcome::Enrolled(enrolled) => {
                        println!(
                            "Enrolled computer as '{}' (key='{}') — reconnecting with dedicated mTLS identity...",
                            enrolled.device_name, enrolled.client_key_id
                        );
                        if let Err(e) = save_enrolled_identity(&enrolled) {
                            eprintln!("Warning: could not persist enrolled identity locally: {}", e);
                        }
                        config.client_key_id = enrolled.client_key_id;
                        config.device_name = enrolled.device_name;
                        config.client_cert_pem = enrolled.client_cert_pem;
                        config.client_key_pem = enrolled.client_key_pem;
                        tls_cfg = match build_tls_client_config(&config) {
                            Ok(c) => c,
                            Err(e) => {
                                eprintln!("Fatal TLS error after enrollment: {}", e);
                                std::process::exit(1);
                            }
                        };
                        continue;
                    }
                    SessionOutcome::UpdatedRestart => return,
                    SessionOutcome::Revoked(reason) => {
                        eprintln!("Client key revoked by server: {}", reason);
                        remove_enrolled_identity(&fleet_key_id);
                        std::process::exit(2);
                    }
                    SessionOutcome::Disconnected(err) => {
                        last_err = err;
                        break;
                    }
                }
            }
        }
        eprintln!("Connection failed: {}", last_err);
        std::process::exit(1);
    }

    let mut backoff_secs = 2u64;
    let mut ep_idx = 0usize;
    loop {
        let session_started = Instant::now();
        let addr = &endpoints[ep_idx % endpoints.len()];
        match run_session(
            &config,
            &fleet_key_id,
            &persistence_key_id,
            active_service_name.as_deref(),
            addr,
            Arc::clone(&tls_cfg),
            start,
            false,
            is_background,
            service_worker,
        )
        .await
        {
            SessionOutcome::CompletedOnce => return,
            SessionOutcome::UpdatedRestart => {
                #[cfg(windows)]
                if service_worker {
                    std::process::exit(win_service::SERVICE_WORKER_UPDATED_EXIT_CODE as i32);
                }
                return;
            }
            SessionOutcome::Enrolled(enrolled) => {
                println!(
                    "Enrolled computer as '{}' (key='{}') — reconnecting with dedicated mTLS identity...",
                    enrolled.device_name, enrolled.client_key_id
                );
                if let Err(e) = save_enrolled_identity(&enrolled) {
                    eprintln!("Warning: could not persist enrolled identity locally: {}", e);
                }
                config.client_key_id = enrolled.client_key_id;
                config.device_name = enrolled.device_name;
                config.client_cert_pem = enrolled.client_cert_pem;
                config.client_key_pem = enrolled.client_key_pem;
                tls_cfg = match build_tls_client_config(&config) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Fatal TLS error after enrollment: {}", e);
                        std::process::exit(1);
                    }
                };
                backoff_secs = 2;
                continue;
            }
            SessionOutcome::Revoked(reason) => {
                eprintln!(
                    "Client key '{}' was revoked by server: {}. Cleaning up persistence and stopping agent.",
                    config.client_key_id, reason
                );
                remove_enrolled_identity(&fleet_key_id);
                let _ = persistence::uninstall_self_with_options(
                    &persistence_key_id,
                    active_service_name.as_deref(),
                    !service_worker,
                );
                std::process::exit(2);
            }
            SessionOutcome::Disconnected(err) => {
                if session_started.elapsed() > Duration::from_secs(30) {
                    backoff_secs = 2;
                }
                if endpoints.len() > 1 {
                    ep_idx = (ep_idx + 1) % endpoints.len();
                    let next_addr = &endpoints[ep_idx];
                    eprintln!(
                        "Session ended on {}: {}. Trying {} in {}s...",
                        addr, err, next_addr, backoff_secs
                    );
                } else {
                    eprintln!("Session ended: {}. Retrying in {}s...", err, backoff_secs);
                }
                time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(30);
            }
        }
    }
}
