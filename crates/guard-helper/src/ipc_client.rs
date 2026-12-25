use crate::error::HelperError;
use guard_policy::{AgentToHelper, HelperToAgent, MAX_IPC_LINE_BYTES};
use std::future::Future;
use std::pin::Pin;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt};

/// Marker trait for bidirectional async IPC byte streams (Named Pipes or in-memory duplex).
pub trait AsyncIpcStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIpcStream for T {}

pub type BoxedIpcStream = Box<dyn AsyncIpcStream>;

/// Abstraction for establishing an IPC connection to `guard-agent`.
pub trait IpcConnector: Send + Sync {
    fn connect(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedIpcStream, HelperError>> + Send + '_>>;
}

/// Write a single JSON-line `HelperToAgent` frame to an async writer.
pub async fn write_helper_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &HelperToAgent,
) -> Result<(), HelperError> {
    let mut bytes = serde_json::to_vec(msg)?;
    if bytes.len() + 1 > MAX_IPC_LINE_BYTES {
        return Err(HelperError::Ipc(format!(
            "Outbound IPC frame exceeded maximum size ({} > {} bytes)",
            bytes.len() + 1,
            MAX_IPC_LINE_BYTES
        )));
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single bounded JSON-line `AgentToHelper` frame from an async buffered reader.
pub async fn read_agent_msg<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> Result<Option<AgentToHelper>, HelperError> {
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        let n = read_bounded_line(reader, &mut buf, MAX_IPC_LINE_BYTES).await?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = std::str::from_utf8(&buf)
            .map_err(|_| HelperError::Ipc("Invalid UTF-8 frame from guard-agent".to_string()))?
            .trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: AgentToHelper = serde_json::from_str(trimmed)?;
        return Ok(Some(msg));
    }
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, HelperError> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if total + take > max_bytes {
                return Err(HelperError::Ipc(format!(
                    "Inbound IPC frame exceeded maximum size ({} bytes)",
                    max_bytes
                )));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err(HelperError::Ipc(format!(
                "Inbound IPC frame exceeded maximum size ({} bytes)",
                max_bytes
            )));
        }
        out.extend_from_slice(available);
        total += len;
        reader.consume(len);
    }
}

/// Windows Named Pipe client connector (`\\.\pipe\TetherGuardHelperV1`) with `ERROR_PIPE_BUSY` retry.
#[cfg(windows)]
pub struct WindowsNamedPipeConnector {
    pipe_name: String,
}

#[cfg(windows)]
impl WindowsNamedPipeConnector {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }
}

#[cfg(windows)]
impl IpcConnector for WindowsNamedPipeConnector {
    fn connect(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedIpcStream, HelperError>> + Send + '_>> {
        let pipe_name = self.pipe_name.clone();
        Box::pin(async move {
            const ERROR_PIPE_BUSY: i32 = 231;
            let mut attempts = 0u32;
            loop {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe_name) {
                    Ok(client) => return Ok(Box::new(client) as BoxedIpcStream),
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                        attempts += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    Err(e) => return Err(HelperError::Io(e)),
                }
            }
        })
    }
}

/// Non-Windows fallback connector returning a clear platform error (tests inject duplex streams).
#[cfg(not(windows))]
pub struct NativeNamedPipeConnector {
    pipe_name: String,
}

#[cfg(not(windows))]
impl NativeNamedPipeConnector {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }
}

#[cfg(not(windows))]
impl IpcConnector for NativeNamedPipeConnector {
    fn connect(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedIpcStream, HelperError>> + Send + '_>> {
        let pipe_name = self.pipe_name.clone();
        Box::pin(async move {
            Err(HelperError::Platform(format!(
                "Windows Named Pipe '{}' is only supported on Windows",
                pipe_name
            )))
        })
    }
}

#[cfg(windows)]
pub type NativeNamedPipeConnector = WindowsNamedPipeConnector;
