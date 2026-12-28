//! On-demand desktop worker process (`guard-agent --desktop-worker --desktop-pipe <path>`).
//!
//! On Windows, `guard-agent` running as `LocalSystem` in Session 0 spawns this worker inside
//! the active console session (`WTSGetActiveConsoleSessionId()`) with a duplicated `SYSTEM`
//! token so parents can see and interact with the kid desktop, lock screen, and UAC prompts
//! with zero idle overhead when no remote session is active.

use crate::remote_session::capture::{
    enumerate_monitors, normalize_max_width, start_desktop_capture, ActiveDesktop, DesktopParams,
    DEFAULT_MAX_WIDTH,
};
use crate::remote_session::clipboard::{get_clipboard_text, set_clipboard_text};
use crate::remote_session::input::InputInjector;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tether_core::{
    read_frame, write_frame, ClientMessage, DesktopCodec, MonitorInfo, ServerMessage, WireFrame,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

pub async fn run_desktop_worker(pipe_path: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let client = open_windows_pipe_client(pipe_path).await?;
        run_worker_loop(client).await
    }
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(pipe_path)
            .await
            .map_err(|e| format!("Failed to connect desktop worker socket '{}': {}", pipe_path, e))?;
        run_worker_loop(stream).await
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pipe_path;
        Err("Desktop worker IPC not supported on this platform".to_string())
    }
}

#[cfg(windows)]
async fn open_windows_pipe_client(
    pipe_path: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match ClientOptions::new().open(pipe_path) {
            Ok(client) => return Ok(client),
            Err(e) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out connecting desktop worker pipe '{}': {}",
                        pipe_path, e
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

async fn run_worker_loop<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
) -> Result<(), String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (control_tx, mut control_rx) = mpsc::channel::<WireFrame>(64);
    let (video_tx, mut video_rx) = mpsc::channel::<WireFrame>(8);

    let writer_task = tokio::spawn(async move {
        loop {
            let next_frame = tokio::select! {
                biased;
                ctrl = control_rx.recv() => match ctrl {
                    Some(f) => f,
                    None => break,
                },
                vid = video_rx.recv() => match vid {
                    Some(f) => f,
                    None => continue,
                },
            };
            if write_frame(&mut writer, &next_frame).await.is_err() {
                break;
            }
        }
    });

    let active_bounds: Arc<Mutex<Option<MonitorInfo>>> = Arc::new(Mutex::new(None));
    let streaming_active = Arc::new(AtomicBool::new(false));
    let input = InputInjector::spawn(Arc::clone(&active_bounds));
    let mut active_desktop: Option<ActiveDesktop> = None;

    while let Ok(Some(frame)) = read_frame(&mut reader).await {
        let Ok(msg) = frame.parse_control::<ServerMessage>() else {
            continue;
        };
        match msg {
            ServerMessage::DesktopStart {
                session_id,
                monitor_index,
                codec,
                quality,
                fps,
                max_width,
            } => {
                if let Some(old) = active_desktop.take() {
                    old.stop();
                }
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
                active_desktop = Some(start_desktop_capture(
                    session_id,
                    params,
                    control_tx.clone(),
                    video_tx.clone(),
                    Arc::clone(&active_bounds),
                    Arc::clone(&streaming_active),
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
                if let Some(ref desk) = active_desktop {
                    if desk.session_id == session_id {
                        desk.update(monitor_index, codec, quality, fps, max_width);
                    }
                }
            }
            ServerMessage::DesktopRequestKeyframe { session_id } => {
                if let Some(ref desk) = active_desktop {
                    if desk.session_id == session_id {
                        desk.request_keyframe();
                    }
                }
            }
            ServerMessage::DesktopStop { .. } => {
                if let Some(desk) = active_desktop.take() {
                    desk.stop();
                }
                break;
            }
            ServerMessage::DesktopListMonitors { session_id } => {
                let tx = control_tx.clone();
                tokio::task::spawn_blocking(move || match enumerate_monitors() {
                    Ok(monitors) => {
                        if let Ok(f) = WireFrame::control(&ClientMessage::DesktopMonitors {
                            session_id,
                            monitors,
                            active_monitor: 0,
                            active_codec: DesktopCodec::JpegTiles,
                        }) {
                            let _ = tx.blocking_send(f);
                        }
                    }
                    Err(e) => {
                        if let Ok(f) = WireFrame::control(&ClientMessage::DesktopError {
                            session_id,
                            error: e,
                        }) {
                            let _ = tx.blocking_send(f);
                        }
                    }
                });
            }
            ServerMessage::InputEvent { event, .. } => {
                input.inject(event);
            }
            ServerMessage::ClipboardGet { req_id } => {
                let tx = control_tx.clone();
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
                        let _ = tx.blocking_send(f);
                    }
                });
            }
            ServerMessage::ClipboardSet { req_id, text } => {
                let tx = control_tx.clone();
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
                        let _ = tx.blocking_send(f);
                    }
                });
            }
            _ => {}
        }
    }

    if let Some(desk) = active_desktop.take() {
        desk.stop();
    }
    drop(control_tx);
    drop(video_tx);
    let _ = writer_task.await;
    Ok(())
}
