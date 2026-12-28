//! On-demand remote assistance manager for `guard-agent`.
//!
//! Provides full Tether parity over TetherGuard's existing mTLS 1.3 tunnel:
//! - Live Remote Desktop (H.264 via OpenH264 + 256×256 dirty-tile JPEG fallback)
//! - Mouse, keyboard, shortcuts, and clipboard sync
//! - Interactive PTY terminal (`portable-pty`)
//! - File manager (browse, mkdir, rename, delete with root protection, SHA-256 upload/download)
//!
//! On Windows when running inside Session 0 (`LocalSystem` service), desktop capture, input
//! injection, and clipboard access run in an on-demand `guard-agent --desktop-worker` child
//! spawned in the active console session with a duplicated `SYSTEM` token (0% idle overhead).

pub mod capture;
pub mod clipboard;
pub mod files;
pub mod input;
pub mod terminal;
#[cfg(windows)]
pub mod win_desktop;
#[cfg(all(feature = "desktop", windows))]
pub mod win_h264;
pub mod worker;

use capture::{
    enumerate_monitors, normalize_max_width, start_desktop_capture, ActiveDesktop, DesktopParams,
    DEFAULT_MAX_WIDTH,
};
use clipboard::{get_clipboard_text, set_clipboard_text};
use files::FileTransferManager;
use guard_policy::GuardAgentEvent;
use input::InputInjector;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use terminal::TerminalManager;
use tether_core::{ClientMessage, DesktopCodec, FrameType, MonitorInfo, ServerMessage, WireFrame, FILE_FLAG_EOF};
#[cfg(windows)]
use tether_core::{read_frame, write_frame};
use tokio::sync::mpsc;

/// Wrap a raw `tether_core::ClientMessage` control frame into `GuardAgentEvent::RemoteSession`
/// so it travels cleanly over TetherGuard's existing mTLS control plane.
pub fn wrap_client_message(msg: ClientMessage) -> Result<WireFrame, String> {
    WireFrame::control(&GuardAgentEvent::RemoteSession { message: msg })
}

enum DesktopBackend {
    InProcess {
        desktop: ActiveDesktop,
        input: InputInjector,
        #[allow(dead_code)]
        active_bounds: Arc<Mutex<Option<MonitorInfo>>>,
        #[allow(dead_code)]
        streaming_active: Arc<AtomicBool>,
    },
    Worker {
        cmd_tx: mpsc::Sender<WireFrame>,
        #[cfg(windows)]
        _child: win_desktop::SpawnedDesktopWorker,
        task: tokio::task::JoinHandle<()>,
    },
}

impl DesktopBackend {
    fn stop(&mut self) {
        match self {
            DesktopBackend::InProcess { desktop, .. } => {
                desktop.stop();
            }
            DesktopBackend::Worker { cmd_tx, task, .. } => {
                if let Ok(f) = WireFrame::control(&ServerMessage::DesktopStop { session_id: 0 }) {
                    let _ = cmd_tx.try_send(f);
                }
                task.abort();
            }
        }
    }
}

/// Manages active remote desktop, PTY terminal, and file transfer sessions for one tunnel link.
pub struct RemoteSessionManager {
    terminal_mgr: TerminalManager,
    file_mgr: FileTransferManager,
    desktop: Option<DesktopBackend>,
    /// Internal adapter channel that wraps `ClientMessage` frames into `GuardAgentEvent::RemoteSession`.
    raw_ctrl_tx: mpsc::Sender<WireFrame>,
    /// Direct tunnel outbound sender for binary `TerminalData` / `FileChunk` frames.
    tunnel_out_tx: mpsc::Sender<WireFrame>,
    /// Bounded non-blocking outbound sender for `DesktopFrame` binary frames.
    video_tx: mpsc::Sender<WireFrame>,
    _adapter_task: tokio::task::JoinHandle<()>,
}

impl RemoteSessionManager {
    pub fn new(tunnel_out_tx: mpsc::Sender<WireFrame>, video_tx: mpsc::Sender<WireFrame>) -> Self {
        let (raw_ctrl_tx, mut raw_ctrl_rx) = mpsc::channel::<WireFrame>(128);
        let fwd_tx = tunnel_out_tx.clone();
        let adapter_task = tokio::spawn(async move {
            while let Some(frame) = raw_ctrl_rx.recv().await {
                if frame.frame_type == FrameType::ControlJson {
                    if let Ok(msg) = frame.parse_control::<ClientMessage>() {
                        if let Ok(wrapped) = wrap_client_message(msg) {
                            let _ = fwd_tx.send(wrapped).await;
                        }
                    }
                } else {
                    let _ = fwd_tx.send(frame).await;
                }
            }
        });

        Self {
            terminal_mgr: TerminalManager::new(),
            file_mgr: FileTransferManager::new(),
            desktop: None,
            raw_ctrl_tx,
            tunnel_out_tx,
            video_tx,
            _adapter_task: adapter_task,
        }
    }

    pub fn send_client_msg(&self, msg: ClientMessage) {
        if let Ok(f) = wrap_client_message(msg) {
            let _ = self.tunnel_out_tx.try_send(f);
        }
    }

    /// Route an incoming binary `FrameType::TerminalData` or `FrameType::FileChunk` frame.
    pub fn handle_binary_frame(&mut self, frame: WireFrame) {
        match frame.frame_type {
            FrameType::TerminalData => {
                if let Ok((session_id, data)) = WireFrame::parse_terminal_data(&frame.payload) {
                    if let Err(e) = self.terminal_mgr.write_input(session_id, data) {
                        self.send_client_msg(ClientMessage::TermError {
                            session_id,
                            error: e,
                        });
                    }
                }
            }
            FrameType::FileChunk => {
                if let Ok((transfer_id, _seq, flags, data)) =
                    WireFrame::parse_file_chunk(&frame.payload)
                {
                    match self.file_mgr.handle_upload_chunk(transfer_id, flags, data) {
                        Ok(Some((bytes, sha256))) => {
                            self.send_client_msg(ClientMessage::FsTransferComplete {
                                transfer_id,
                                bytes,
                                sha256,
                            });
                        }
                        Ok(None) => {
                            let _ = flags == FILE_FLAG_EOF;
                        }
                        Err(e) => {
                            self.send_client_msg(ClientMessage::FsTransferError {
                                transfer_id,
                                error: e,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Handle a `tether_core::ServerMessage` received inside `GuardServerCommand::RemoteSession`.
    /// Returns `Some(true)` when a desktop session started and `Some(false)` when stopped, so the
    /// caller can emit kid-visible transparency toasts via `EnforcementEngine`.
    pub async fn handle_control_message(&mut self, msg: ServerMessage) -> Option<bool> {
        match msg {
            ServerMessage::DesktopStart {
                session_id,
                monitor_index,
                codec,
                quality,
                fps,
                max_width,
            } => {
                self.stop_desktop();
                let start_msg = ServerMessage::DesktopStart {
                    session_id,
                    monitor_index,
                    codec,
                    quality,
                    fps,
                    max_width,
                };
                if let Err(e) = self.start_desktop(session_id, start_msg).await {
                    self.send_client_msg(ClientMessage::DesktopError {
                        session_id,
                        error: e,
                    });
                    return None;
                }
                Some(true)
            }
            ServerMessage::DesktopUpdate {
                session_id,
                monitor_index,
                codec,
                quality,
                fps,
                max_width,
            } => {
                match self.desktop.as_ref() {
                    Some(DesktopBackend::InProcess { desktop, .. }) => {
                        if desktop.session_id == session_id {
                            desktop.update(monitor_index, codec, quality, fps, max_width);
                        }
                    }
                    Some(DesktopBackend::Worker { cmd_tx, .. }) => {
                        let m = ServerMessage::DesktopUpdate {
                            session_id,
                            monitor_index,
                            codec,
                            quality,
                            fps,
                            max_width,
                        };
                        if let Ok(f) = WireFrame::control(&m) {
                            let _ = cmd_tx.try_send(f);
                        }
                    }
                    None => {}
                }
                None
            }
            ServerMessage::DesktopRequestKeyframe { session_id } => {
                match self.desktop.as_ref() {
                    Some(DesktopBackend::InProcess { desktop, .. }) => {
                        if desktop.session_id == session_id {
                            desktop.request_keyframe();
                        }
                    }
                    Some(DesktopBackend::Worker { cmd_tx, .. }) => {
                        if let Ok(f) =
                            WireFrame::control(&ServerMessage::DesktopRequestKeyframe { session_id })
                        {
                            let _ = cmd_tx.try_send(f);
                        }
                    }
                    None => {}
                }
                None
            }
            ServerMessage::DesktopStop { .. } => {
                let was_active = self.desktop.is_some();
                self.stop_desktop();
                if was_active {
                    Some(false)
                } else {
                    None
                }
            }
            ServerMessage::DesktopListMonitors { session_id } => {
                if let Some(DesktopBackend::Worker { cmd_tx, .. }) = self.desktop.as_ref() {
                    if let Ok(f) =
                        WireFrame::control(&ServerMessage::DesktopListMonitors { session_id })
                    {
                        let _ = cmd_tx.try_send(f);
                    }
                    return None;
                }
                let ctrl = self.raw_ctrl_tx.clone();
                tokio::task::spawn_blocking(move || match enumerate_monitors() {
                    Ok(monitors) => {
                        if let Ok(f) = WireFrame::control(&ClientMessage::DesktopMonitors {
                            session_id,
                            monitors,
                            active_monitor: 0,
                            active_codec: DesktopCodec::JpegTiles,
                        }) {
                            let _ = ctrl.blocking_send(f);
                        }
                    }
                    Err(e) => {
                        if let Ok(f) = WireFrame::control(&ClientMessage::DesktopError {
                            session_id,
                            error: e,
                        }) {
                            let _ = ctrl.blocking_send(f);
                        }
                    }
                });
                None
            }
            ServerMessage::InputEvent { session_id, event } => {
                match self.desktop.as_ref() {
                    Some(DesktopBackend::InProcess { input, .. }) => {
                        input.inject(event);
                    }
                    Some(DesktopBackend::Worker { cmd_tx, .. }) => {
                        if let Ok(f) =
                            WireFrame::control(&ServerMessage::InputEvent { session_id, event })
                        {
                            let _ = cmd_tx.try_send(f);
                        }
                    }
                    None => {}
                }
                None
            }
            ServerMessage::ClipboardGet { req_id } => {
                if let Some(DesktopBackend::Worker { cmd_tx, .. }) = self.desktop.as_ref() {
                    if let Ok(f) = WireFrame::control(&ServerMessage::ClipboardGet { req_id }) {
                        let _ = cmd_tx.try_send(f);
                    }
                    return None;
                }
                let ctrl = self.raw_ctrl_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let msg = match get_clipboard_text() {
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
                        let _ = ctrl.blocking_send(f);
                    }
                });
                None
            }
            ServerMessage::ClipboardSet { req_id, text } => {
                if let Some(DesktopBackend::Worker { cmd_tx, .. }) = self.desktop.as_ref() {
                    if let Ok(f) = WireFrame::control(&ServerMessage::ClipboardSet { req_id, text })
                    {
                        let _ = cmd_tx.try_send(f);
                    }
                    return None;
                }
                let ctrl = self.raw_ctrl_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let msg = match set_clipboard_text(&text) {
                        Ok(()) => ClientMessage::ClipboardData {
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
                        let _ = ctrl.blocking_send(f);
                    }
                });
                None
            }
            ServerMessage::TermOpen {
                session_id,
                shell,
                cols,
                rows,
            } => {
                match self.terminal_mgr.open(
                    session_id,
                    shell,
                    cols,
                    rows,
                    self.raw_ctrl_tx.clone(),
                    self.tunnel_out_tx.clone(),
                ) {
                    Ok(chosen) => self.send_client_msg(ClientMessage::TermOpened {
                        session_id,
                        shell: chosen,
                    }),
                    Err(e) => self.send_client_msg(ClientMessage::TermError {
                        session_id,
                        error: e,
                    }),
                }
                None
            }
            ServerMessage::TermResize {
                session_id,
                cols,
                rows,
            } => {
                if let Err(e) = self.terminal_mgr.resize(session_id, cols, rows) {
                    self.send_client_msg(ClientMessage::TermError {
                        session_id,
                        error: e,
                    });
                }
                None
            }
            ServerMessage::TermClose { session_id } => {
                self.terminal_mgr.close(session_id);
                self.send_client_msg(ClientMessage::TermClosed {
                    session_id,
                    reason: "Closed by parent".to_string(),
                });
                None
            }
            ServerMessage::FsListDrives { req_id } => {
                let (drives, shortcuts) = self.file_mgr.list_drives();
                self.send_client_msg(ClientMessage::FsDrivesResult {
                    req_id,
                    drives,
                    shortcuts,
                });
                None
            }
            ServerMessage::FsListDir { req_id, path } => {
                let msg = match self.file_mgr.list_dir(&path) {
                    Ok((canonical, entries)) => ClientMessage::FsDirResult {
                        req_id,
                        path: canonical,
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
                self.send_client_msg(msg);
                None
            }
            ServerMessage::FsMkdir { req_id, path } => {
                let msg = match self.file_mgr.mkdir(&path) {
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
                self.send_client_msg(msg);
                None
            }
            ServerMessage::FsRename { req_id, from, to } => {
                let msg = match self.file_mgr.rename(&from, &to) {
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
                self.send_client_msg(msg);
                None
            }
            ServerMessage::FsDelete {
                req_id,
                path,
                recursive,
            } => {
                let msg = match self.file_mgr.delete(&path, recursive) {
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
                self.send_client_msg(msg);
                None
            }
            ServerMessage::FsUploadStart {
                transfer_id,
                dir,
                filename,
                total_size,
            } => {
                if let Err(e) = self
                    .file_mgr
                    .start_upload(transfer_id, &dir, &filename, total_size)
                {
                    self.send_client_msg(ClientMessage::FsTransferError {
                        transfer_id,
                        error: e,
                    });
                }
                None
            }
            ServerMessage::FsDownloadStart { transfer_id, path } => {
                self.file_mgr.start_download(
                    transfer_id,
                    path,
                    self.raw_ctrl_tx.clone(),
                    self.tunnel_out_tx.clone(),
                );
                None
            }
            ServerMessage::FsTransferCancel { transfer_id } => {
                self.file_mgr.cancel(transfer_id);
                None
            }
            _ => None,
        }
    }

    async fn start_desktop(
        &mut self,
        session_id: u32,
        start_msg: ServerMessage,
    ) -> Result<(), String> {
        #[cfg(windows)]
        if win_desktop::is_session_zero() {
            return self.start_windows_session0_worker(start_msg).await;
        }

        let ServerMessage::DesktopStart {
            monitor_index,
            codec,
            quality,
            fps,
            max_width,
            ..
        } = start_msg
        else {
            return Err("Invalid start message".to_string());
        };
        let active_bounds: Arc<Mutex<Option<MonitorInfo>>> = Arc::new(Mutex::new(None));
        let streaming_active = Arc::new(AtomicBool::new(false));
        let input = InputInjector::spawn(Arc::clone(&active_bounds));
        let params = DesktopParams {
            monitor_index,
            codec,
            quality: quality.clamp(30, 95),
            fps: fps.clamp(2, 60),
            max_width: max_width
                .map(normalize_max_width)
                .unwrap_or(DEFAULT_MAX_WIDTH),
            force_keyframe: true,
        };
        let desktop = start_desktop_capture(
            session_id,
            params,
            self.raw_ctrl_tx.clone(),
            self.video_tx.clone(),
            Arc::clone(&active_bounds),
            Arc::clone(&streaming_active),
        );
        self.desktop = Some(DesktopBackend::InProcess {
            desktop,
            input,
            active_bounds,
            streaming_active,
        });
        Ok(())
    }

    #[cfg(windows)]
    async fn start_windows_session0_worker(&mut self, start_msg: ServerMessage) -> Result<(), String> {
        let pipe_name = format!(
            r"\\.\pipe\tetherguard-desktop-{}",
            uuid::Uuid::new_v4().simple()
        );
        let raw_handle = win_desktop::create_system_only_pipe_handle(&pipe_name)?;
        let server = unsafe {
            tokio::net::windows::named_pipe::NamedPipeServer::from_raw_handle(raw_handle as _)
                .map_err(|e| format!("Failed to wrap desktop pipe server: {}", e))?
        };
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Failed to locate guard-agent binary: {}", e))?;
        let child = win_desktop::spawn_desktop_worker_in_active_session(&exe_path, &pipe_name)?;

        tokio::time::timeout(std::time::Duration::from_secs(10), server.connect())
            .await
            .map_err(|_| "Timed out waiting for desktop worker to connect".to_string())?
            .map_err(|e| format!("Desktop worker pipe connect failed: {}", e))?;

        {
            use std::os::windows::io::AsRawHandle;
            win_desktop::verify_pipe_client_pid(server.as_raw_handle() as _, child.pid)?;
        }

        let (mut reader, mut writer) = tokio::io::split(server);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<WireFrame>(128);
        let initial_frame = WireFrame::control(&start_msg)?;
        let _ = cmd_tx.send(initial_frame).await;

        let ctrl_tx = self.raw_ctrl_tx.clone();
        let vid_tx = self.video_tx.clone();
        let task = tokio::spawn(async move {
            let writer_task = tokio::spawn(async move {
                while let Some(frame) = cmd_rx.recv().await {
                    if write_frame(&mut writer, &frame).await.is_err() {
                        break;
                    }
                }
            });
            while let Ok(Some(frame)) = read_frame(&mut reader).await {
                if frame.frame_type == FrameType::DesktopFrame {
                    let _ = vid_tx.try_send(frame);
                } else {
                    let _ = ctrl_tx.try_send(frame);
                }
            }
            writer_task.abort();
        });

        self.desktop = Some(DesktopBackend::Worker {
            cmd_tx,
            _child: child,
            task,
        });
        Ok(())
    }

    pub fn stop_desktop(&mut self) {
        if let Some(mut d) = self.desktop.take() {
            d.stop();
        }
    }

    pub fn shutdown_all(&mut self) {
        self.stop_desktop();
        self.terminal_mgr.close_all();
        self.file_mgr.cancel_all();
        self._adapter_task.abort();
    }
}

impl Drop for RemoteSessionManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}
