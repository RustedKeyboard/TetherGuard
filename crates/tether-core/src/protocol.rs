use crate::signing::DesktopCodec;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum binary wire frame payload (4 MiB — supports high-res keyframes & chunked files).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// File transfer chunk size (128 KiB).
pub const FILE_CHUNK_SIZE: usize = 128 * 1024;

/// Multiplexed binary wire frame types over the mTLS 1.3 connection AND browser WebSockets.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameType {
    ControlJson = 0x01,
    DesktopFrame = 0x02,
    TerminalData = 0x03,
    FileChunk = 0x04,
    Thumbnail = 0x05,
    UpdateChunk = 0x06,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0x01 => Ok(Self::ControlJson),
            0x02 => Ok(Self::DesktopFrame),
            0x03 => Ok(Self::TerminalData),
            0x04 => Ok(Self::FileChunk),
            0x05 => Ok(Self::Thumbnail),
            0x06 => Ok(Self::UpdateChunk),
            other => Err(format!("Unknown wire frame type: 0x{:02x}", other)),
        }
    }
}

/// Binary desktop frame codec byte inside `FrameType::DesktopFrame` payload.
pub const DESKTOP_WIRE_CODEC_JPEG_TILES: u8 = 1;
pub const DESKTOP_WIRE_CODEC_H264: u8 = 2;

/// Flags inside `FrameType::FileChunk` payload.
pub const FILE_FLAG_DATA: u8 = 0;
pub const FILE_FLAG_EOF: u8 = 1;
pub const FILE_FLAG_CANCEL: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
}

impl WireFrame {
    pub fn control<T: Serialize>(msg: &T) -> Result<Self, String> {
        let payload =
            serde_json::to_vec(msg).map_err(|e| format!("Serialize control JSON failed: {}", e))?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err("Control JSON exceeds maximum frame size".to_string());
        }
        Ok(Self {
            frame_type: FrameType::ControlJson,
            payload,
        })
    }

    pub fn parse_control<T: DeserializeOwned>(&self) -> Result<T, String> {
        if self.frame_type != FrameType::ControlJson {
            return Err(format!(
                "Expected ControlJson frame, got {:?}",
                self.frame_type
            ));
        }
        serde_json::from_slice(&self.payload)
            .map_err(|e| format!("Deserialize control JSON failed: {}", e))
    }

    pub fn terminal_data(session_id: u32, data: &[u8]) -> Self {
        let mut payload = Vec::with_capacity(4 + data.len());
        payload.extend_from_slice(&session_id.to_be_bytes());
        payload.extend_from_slice(data);
        Self {
            frame_type: FrameType::TerminalData,
            payload,
        }
    }

    pub fn parse_terminal_data(payload: &[u8]) -> Result<(u32, &[u8]), String> {
        if payload.len() < 4 {
            return Err("Truncated terminal data frame".to_string());
        }
        let session_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        Ok((session_id, &payload[4..]))
    }

    pub fn file_chunk(transfer_id: u32, seq: u32, flags: u8, data: &[u8]) -> Self {
        let mut payload = Vec::with_capacity(9 + data.len());
        payload.extend_from_slice(&transfer_id.to_be_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.push(flags);
        payload.extend_from_slice(data);
        Self {
            frame_type: FrameType::FileChunk,
            payload,
        }
    }

    pub fn parse_file_chunk(payload: &[u8]) -> Result<(u32, u32, u8, &[u8]), String> {
        if payload.len() < 9 {
            return Err("Truncated file chunk frame".to_string());
        }
        let transfer_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let flags = payload[8];
        Ok((transfer_id, seq, flags, &payload[9..]))
    }

    pub fn update_chunk(update_id: u32, seq: u32, flags: u8, data: &[u8]) -> Self {
        let mut payload = Vec::with_capacity(9 + data.len());
        payload.extend_from_slice(&update_id.to_be_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.push(flags);
        payload.extend_from_slice(data);
        Self {
            frame_type: FrameType::UpdateChunk,
            payload,
        }
    }

    pub fn parse_update_chunk(payload: &[u8]) -> Result<(u32, u32, u8, &[u8]), String> {
        Self::parse_file_chunk(payload)
    }

    /// Encode into `[frame_type: u8][payload_len: u32 BE][payload]` for mTLS stream.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.push(self.frame_type as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Encode into `[frame_type: u8][payload]` for WebSocket binary messages (WS is already framed).
    pub fn to_ws_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(self.frame_type as u8);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn from_ws_binary(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("Empty WebSocket binary frame".to_string());
        }
        let frame_type = FrameType::from_u8(bytes[0])?;
        if bytes.len() - 1 > MAX_FRAME_BYTES {
            return Err("WebSocket binary frame exceeds maximum allowed size".to_string());
        }
        Ok(Self {
            frame_type,
            payload: bytes[1..].to_vec(),
        })
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WireFrame,
) -> Result<(), String> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "Outbound frame payload {} exceeds max {}",
            frame.payload.len(),
            MAX_FRAME_BYTES
        ));
    }
    let mut header = [0u8; 5];
    header[0] = frame.frame_type as u8;
    header[1..5].copy_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    if frame.payload.is_empty() {
        writer
            .write_all(&header)
            .await
            .map_err(|e| format!("Write frame header failed: {}", e))?;
    } else if frame.payload.len() <= 4091 {
        // Coalesce small frames (control JSON, input events, acks) into one single write
        // so TLS/TCP never emits a separate 5-byte header record.
        let mut stack_buf = [0u8; 4096];
        let total = 5 + frame.payload.len();
        stack_buf[..5].copy_from_slice(&header);
        stack_buf[5..total].copy_from_slice(&frame.payload);
        writer
            .write_all(&stack_buf[..total])
            .await
            .map_err(|e| format!("Write frame failed: {}", e))?;
    } else {
        writer
            .write_all(&header)
            .await
            .map_err(|e| format!("Write frame header failed: {}", e))?;
        writer
            .write_all(&frame.payload)
            .await
            .map_err(|e| format!("Write frame payload failed: {}", e))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("Flush frame failed: {}", e))?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<WireFrame>, String> {
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("Read frame header failed: {}", e)),
    }
    let frame_type = FrameType::from_u8(header[0])?;
    let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(format!(
            "Incoming frame length {} exceeds limit {}",
            payload_len, MAX_FRAME_BYTES
        ));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("Read frame payload failed: {}", e))?;
    }
    Ok(Some(WireFrame {
        frame_type,
        payload,
    }))
}

/// Read the next multiplexed wire frame, returning an error if no complete frame arrives
/// within `idle_timeout` so silent or half-open peers cannot hold tunnel resources forever.
pub async fn read_frame_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    idle_timeout: std::time::Duration,
) -> Result<Option<WireFrame>, String> {
    match tokio::time::timeout(idle_timeout, read_frame(reader)).await {
        Ok(res) => res,
        Err(_) => Err(format!(
            "Tunnel read timed out after {}s of inactivity",
            idle_timeout.as_secs()
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub index: usize,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub is_primary: bool,
    pub scale_factor: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonKind {
    Left,
    Right,
    Middle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteInput {
    MouseMove {
        /// Normalized [0.0, 1.0] X within the active monitor
        nx: f64,
        /// Normalized [0.0, 1.0] Y within the active monitor
        ny: f64,
    },
    MouseDown {
        nx: f64,
        ny: f64,
        button: MouseButtonKind,
    },
    MouseUp {
        nx: f64,
        ny: f64,
        button: MouseButtonKind,
    },
    MouseWheel {
        dx: i32,
        dy: i32,
    },
    KeyDown {
        code: String,
        #[serde(default)]
        key: String,
    },
    KeyUp {
        code: String,
        #[serde(default)]
        key: String,
    },
    Text {
        text: String,
    },
    Shortcut {
        /// e.g. "win", "alt_tab", "ctrl_shift_esc", "ctrl_c", "ctrl_v", "esc"
        name: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_epoch: u64,
    pub readonly: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FsShortcut {
    pub label: String,
    pub path: String,
}

/// Live host telemetry reported alongside periodic client heartbeats.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SystemTelemetry {
    pub cpu_percent: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub system_uptime_secs: u64,
    #[serde(default)]
    pub local_ips: Vec<String>,
    #[serde(default)]
    pub os_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub mem_bytes: u64,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: String,
    #[serde(default)]
    pub start_type: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

impl ServiceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerCommand {
    Reboot,
    Shutdown,
    Lock,
}

impl PowerCommand {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
            Self::Lock => "lock",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScriptShell {
    Powershell,
    Cmd,
    Bash,
    Sh,
}

impl ScriptShell {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Powershell => "powershell",
            Self::Cmd => "cmd",
            Self::Bash => "bash",
            Self::Sh => "sh",
        }
    }
}

/// Control messages sent from `tether-agent` to `tether-server` (or relayed to browser viewer).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Hello {
        hostname: String,
        os: String,
        arch: String,
        agent_version: String,
        #[serde(default)]
        desktop_codec: DesktopCodec,
        #[serde(default)]
        persistence_installed: bool,
        #[serde(default)]
        target_id: Option<String>,
        #[serde(default)]
        machine_id: Option<String>,
    },
    Heartbeat {
        uptime_secs: u64,
        #[serde(default)]
        telemetry: Option<SystemTelemetry>,
    },
    PersistenceStatus {
        installed: bool,
        detail: String,
    },
    ProcListResult {
        req_id: u32,
        processes: Vec<ProcessInfo>,
        #[serde(default)]
        error: Option<String>,
    },
    SvcListResult {
        req_id: u32,
        services: Vec<ServiceInfo>,
        #[serde(default)]
        error: Option<String>,
    },
    SystemOpResult {
        req_id: u32,
        ok: bool,
        detail: String,
    },
    ScriptResult {
        job_id: String,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        timed_out: bool,
    },
    AgentUpdateStatus {
        update_id: u32,
        stage: String,
        ok: bool,
        detail: String,
    },
    ClipboardData {
        req_id: u32,
        text: String,
        #[serde(default)]
        error: Option<String>,
    },
    DesktopMonitors {
        session_id: u32,
        monitors: Vec<MonitorInfo>,
        active_monitor: usize,
        active_codec: DesktopCodec,
    },
    DesktopError {
        session_id: u32,
        error: String,
    },
    FsDrivesResult {
        req_id: u32,
        drives: Vec<String>,
        shortcuts: Vec<FsShortcut>,
    },
    FsDirResult {
        req_id: u32,
        path: String,
        entries: Vec<FsEntry>,
        error: Option<String>,
    },
    FsOpResult {
        req_id: u32,
        ok: bool,
        error: Option<String>,
    },
    FsDownloadMeta {
        transfer_id: u32,
        filename: String,
        total_size: u64,
    },
    FsTransferComplete {
        transfer_id: u32,
        bytes: u64,
        sha256: String,
    },
    FsTransferError {
        transfer_id: u32,
        error: String,
    },
    TermOpened {
        session_id: u32,
        shell: String,
    },
    TermClosed {
        session_id: u32,
        reason: String,
    },
    TermError {
        session_id: u32,
        error: String,
    },
}

/// Control messages sent from `tether-server` (or browser viewer via WebSocket) to `tether-agent`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Welcome {
        client_key_id: String,
        group_id: String,
        group_name: String,
        permissions: Vec<String>,
        heartbeat_interval_secs: u64,
        #[serde(default = "default_thumbnail_interval")]
        thumbnail_interval_secs: u64,
    },
    /// Issued when an agent connects using a reusable "Use Computer Name" fleet enrollment key.
    /// The agent saves this unique per-machine mTLS identity locally and reconnects immediately.
    EnrollIdentity {
        client_key_id: String,
        device_name: String,
        client_cert_pem: String,
        client_key_pem: String,
    },
    ThumbnailConfig {
        interval_secs: u64,
    },
    SetPersistence {
        enabled: bool,
    },
    HeartbeatAck {
        server_time: u64,
    },
    Revoked {
        reason: String,
    },
    Error {
        message: String,
    },
    DesktopStart {
        session_id: u32,
        #[serde(default)]
        monitor_index: usize,
        #[serde(default)]
        codec: DesktopCodec,
        #[serde(default = "default_quality")]
        quality: u8,
        #[serde(default = "default_fps")]
        fps: u8,
        #[serde(default)]
        max_width: Option<u16>,
    },
    DesktopUpdate {
        session_id: u32,
        #[serde(default)]
        monitor_index: Option<usize>,
        #[serde(default)]
        codec: Option<DesktopCodec>,
        #[serde(default)]
        quality: Option<u8>,
        #[serde(default)]
        fps: Option<u8>,
        #[serde(default)]
        max_width: Option<u16>,
    },
    DesktopRequestKeyframe {
        session_id: u32,
    },
    DesktopStop {
        session_id: u32,
    },
    DesktopListMonitors {
        session_id: u32,
    },
    ClipboardGet {
        req_id: u32,
    },
    ClipboardSet {
        req_id: u32,
        text: String,
    },
    InputEvent {
        session_id: u32,
        event: RemoteInput,
    },
    FsListDrives {
        req_id: u32,
    },
    FsListDir {
        req_id: u32,
        path: String,
    },
    FsMkdir {
        req_id: u32,
        path: String,
    },
    FsRename {
        req_id: u32,
        from: String,
        to: String,
    },
    FsDelete {
        req_id: u32,
        path: String,
        #[serde(default)]
        recursive: bool,
    },
    FsDownloadStart {
        transfer_id: u32,
        path: String,
    },
    FsUploadStart {
        transfer_id: u32,
        dir: String,
        filename: String,
        total_size: u64,
    },
    FsTransferCancel {
        transfer_id: u32,
    },
    TermOpen {
        session_id: u32,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default = "default_cols")]
        cols: u16,
        #[serde(default = "default_rows")]
        rows: u16,
    },
    TermResize {
        session_id: u32,
        cols: u16,
        rows: u16,
    },
    TermClose {
        session_id: u32,
    },
    ProcList {
        req_id: u32,
    },
    ProcKill {
        req_id: u32,
        pid: u32,
    },
    SvcList {
        req_id: u32,
    },
    SvcAction {
        req_id: u32,
        name: String,
        action: ServiceAction,
    },
    PowerAction {
        req_id: u32,
        action: PowerCommand,
    },
    RunScript {
        job_id: String,
        shell: ScriptShell,
        script: String,
        #[serde(default = "default_script_timeout")]
        timeout_secs: u64,
    },
    AgentUpdateStart {
        update_id: u32,
        target_version: String,
        total_size: u64,
        sha256: String,
    },
}

fn default_script_timeout() -> u64 {
    60
}
fn default_quality() -> u8 {
    70
}
fn default_fps() -> u8 {
    15
}
fn default_cols() -> u16 {
    100
}
fn default_rows() -> u16 {
    30
}
fn default_thumbnail_interval() -> u64 {
    15
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frame_round_trip_and_ws_encoding() {
        let term = WireFrame::terminal_data(42, b"hello\r\n");
        let ws = term.to_ws_binary();
        let parsed = WireFrame::from_ws_binary(&ws).unwrap();
        assert_eq!(parsed.frame_type, FrameType::TerminalData);
        let (sid, data) = WireFrame::parse_terminal_data(&parsed.payload).unwrap();
        assert_eq!(sid, 42);
        assert_eq!(data, b"hello\r\n");

        let chunk = WireFrame::file_chunk(7, 3, FILE_FLAG_EOF, b"abc");
        let (tid, seq, flags, bytes) = WireFrame::parse_file_chunk(&chunk.payload).unwrap();
        assert_eq!((tid, seq, flags, bytes), (7, 3, FILE_FLAG_EOF, &b"abc"[..]));
    }

    #[tokio::test]
    async fn async_write_and_read_frame_small_and_large() {
        let (mut client, mut server) = tokio::io::duplex(128 * 1024);

        let small = WireFrame::control(&ServerMessage::HeartbeatAck { server_time: 12345 })
            .unwrap();
        let large_bytes = vec![0xABu8; 10_000];
        let large = WireFrame::file_chunk(9, 1, FILE_FLAG_DATA, &large_bytes);

        write_frame(&mut client, &small).await.unwrap();
        write_frame(&mut client, &large).await.unwrap();
        drop(client);

        let got_small = read_frame(&mut server).await.unwrap().unwrap();
        let msg: ServerMessage = got_small.parse_control().unwrap();
        match msg {
            ServerMessage::HeartbeatAck { server_time } => assert_eq!(server_time, 12345),
            other => panic!("Unexpected message: {:?}", other),
        }

        let got_large = read_frame(&mut server).await.unwrap().unwrap();
        let (tid, seq, flags, data) = WireFrame::parse_file_chunk(&got_large.payload).unwrap();
        assert_eq!((tid, seq, flags), (9, 1, FILE_FLAG_DATA));
        assert_eq!(data, large_bytes.as_slice());

        // Clean EOF returns Ok(None).
        assert!(read_frame(&mut server).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn read_frame_with_timeout_errors_on_idle_stream() {
        let (_client, mut server) = tokio::io::duplex(1024);
        let err = read_frame_with_timeout(&mut server, std::time::Duration::from_millis(80))
            .await
            .expect_err("idle stream should time out");
        assert!(
            err.contains("timed out"),
            "unexpected timeout error message: {}",
            err
        );
    }
}
