use crate::error::AgentError;
pub use guard_policy::{
    AgentToHelper, HelperToAgent, DEFAULT_HELPER_PIPE_NAME, MAX_IPC_LINE_BYTES,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

/// Authenticated peer identity verified by `guard-agent` from OS kernel metadata (never trusted from JSON).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIpcPeer {
    pub pid: u32,
    pub session_id: u32,
    pub user_sid: String,
    pub group_sids: Vec<String>,
}

/// Cross-platform JSON-line IPC stream handler used by both the Windows Named Pipe listener
/// and `tokio::io::duplex` / loopback integration tests.
pub async fn serve_ipc_stream<S, F, Fut>(
    stream: S,
    peer: VerifiedIpcPeer,
    handler: Arc<F>,
) -> Result<(), AgentError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(VerifiedIpcPeer, HelperToAgent) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Vec<AgentToHelper>> + Send,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(reader);
    let mut line_buf = Vec::with_capacity(1024);

    loop {
        line_buf.clear();
        let n = read_bounded_line(&mut buf_reader, &mut line_buf, MAX_IPC_LINE_BYTES).await?;
        if n == 0 {
            break;
        }
        let line = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                write_ipc_message(
                    &mut writer,
                    &AgentToHelper::Error {
                        message: "Invalid UTF-8 IPC frame".to_string(),
                    },
                )
                .await?;
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }
        let msg: HelperToAgent = match serde_json::from_str(line) {
            Ok(m) => m,
            Err(e) => {
                write_ipc_message(
                    &mut writer,
                    &AgentToHelper::Error {
                        message: format!("Malformed IPC JSON: {}", e),
                    },
                )
                .await?;
                continue;
            }
        };
        let replies = handler(peer.clone(), msg).await;
        for reply in replies {
            write_ipc_message(&mut writer, &reply).await?;
        }
    }

    Ok(())
}

/// Write a single JSON-line `AgentToHelper` or `HelperToAgent` message to an async writer.
pub async fn write_ipc_message<W: AsyncWrite + Unpin, M: Serialize>(
    writer: &mut W,
    msg: &M,
) -> Result<(), AgentError> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single JSON-line message from an async buffered reader.
pub async fn read_ipc_message<R: AsyncBufReadExt + Unpin, M: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<Option<M>, AgentError> {
    let mut buf = Vec::with_capacity(512);
    let n = read_bounded_line(reader, &mut buf, MAX_IPC_LINE_BYTES).await?;
    if n == 0 {
        return Ok(None);
    }
    let msg: M = serde_json::from_slice(&buf)?;
    Ok(Some(msg))
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, AgentError> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if total + take > max_bytes {
                return Err(AgentError::Ipc(format!(
                    "IPC frame exceeded maximum size ({} bytes)",
                    max_bytes
                )));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err(AgentError::Ipc(format!(
                "IPC frame exceeded maximum size ({} bytes)",
                max_bytes
            )));
        }
        out.extend_from_slice(available);
        total += len;
        reader.consume(len);
    }
}

/// Windows Named Pipe IPC server with explicit SDDL (`SYSTEM` Full Control + `Authenticated Users` R/W)
/// and kernel-verified peer PID, WTS session ID, and user SID via `GetNamedPipeClientProcessId`.
#[cfg(windows)]
pub mod windows_pipe {
    use super::*;
    use crate::platform::windows::query_process_identity;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    /// SDDL: SYSTEM (SY) = Generic All; Authenticated Users (AU) = Generic Read + Generic Write.
    const HELPER_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GRGW;;;AU)";

    fn create_secured_pipe_instance(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, AgentError> {
        let sddl_w: Vec<u16> = OsStr::new(HELPER_PIPE_SDDL)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sd_ptr: *mut c_void = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            return Err(AgentError::Ipc(
                "Failed to construct Windows Named Pipe SDDL security descriptor".to_string(),
            ));
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);

        let result = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        };
        unsafe {
            LocalFree(sd_ptr as HLOCAL);
        }
        result.map_err(AgentError::Io)
    }

    fn verify_pipe_client(
        pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> Result<VerifiedIpcPeer, AgentError> {
        let raw_handle = pipe.as_raw_handle();
        let mut client_pid: u32 = 0;
        let ok = unsafe { GetNamedPipeClientProcessId(raw_handle as _, &mut client_pid) };
        if ok == 0 || client_pid == 0 {
            return Err(AgentError::Ipc(
                "GetNamedPipeClientProcessId failed for connecting helper".to_string(),
            ));
        }
        let (session_id, user_sid, group_sids) = query_process_identity(client_pid).ok_or_else(|| {
            AgentError::Ipc(format!(
                "Unable to verify Windows session/SID for helper PID {}",
                client_pid
            ))
        })?;
        Ok(VerifiedIpcPeer {
            pid: client_pid,
            session_id,
            user_sid,
            group_sids,
        })
    }

    /// Run the Windows Named Pipe accept loop until `shutdown` is cancelled.
    pub async fn run_named_pipe_server<F, Fut>(
        pipe_name: String,
        handler: Arc<F>,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<(), AgentError>
    where
        F: Fn(VerifiedIpcPeer, HelperToAgent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<AgentToHelper>> + Send + 'static,
    {
        let mut server = create_secured_pipe_instance(&pipe_name, true)?;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                res = server.connect() => {
                    res?;
                    let connected = server;
                    server = create_secured_pipe_instance(&pipe_name, false)?;
                    let h = handler.clone();
                    tokio::spawn(async move {
                        match verify_pipe_client(&connected) {
                            Ok(peer) => {
                                if let Err(e) = serve_ipc_stream(connected, peer, h).await {
                                    tracing::debug!(error = %e, "Helper IPC session closed");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "Rejected unverified helper IPC connection");
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

/// Unix domain socket IPC server for Linux/macOS with kernel-verified peer UID/GID/PID
/// (`SO_PEERCRED` / `LOCAL_PEERCRED`), group resolution, and login session detection.
#[cfg(unix)]
pub mod unix_socket {
    use super::*;
    use std::collections::HashSet;
    use tether_core::ipc::{UnixAgentIpc, UnixPeerCred};

    fn resolve_unix_groups_for_uid(uid: u32, primary_gid: u32) -> Vec<String> {
        let mut groups: HashSet<String> = HashSet::new();
        let uid_str = uid.to_string();
        let gid_str = primary_gid.to_string();

        let username = std::fs::read_to_string("/etc/passwd")
            .ok()
            .and_then(|content| {
                content.lines().find_map(|line| {
                    let parts: Vec<&str> = line.split(':').collect();
                    if parts.len() >= 3 && parts[2].trim() == uid_str {
                        Some(parts[0].trim().to_string())
                    } else {
                        None
                    }
                })
            });

        if let Ok(group_content) = std::fs::read_to_string("/etc/group") {
            for line in group_content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let parts: Vec<&str> = trimmed.split(':').collect();
                if parts.len() < 4 {
                    continue;
                }
                let gname = parts[0].trim();
                if gname.is_empty() {
                    continue;
                }
                let is_primary = parts[2].trim() == gid_str;
                let is_member = username
                    .as_deref()
                    .map(|uname| parts[3].split(',').map(str::trim).any(|m| m == uname))
                    .unwrap_or(false);
                if is_primary || is_member {
                    groups.insert(gname.to_string());
                }
            }
        }

        let mut out: Vec<String> = groups.into_iter().collect();
        out.sort();
        out
    }

    fn resolve_unix_session_id(pid: u32, uid: u32) -> u32 {
        if pid > 0 {
            if let Ok(cgroup) = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)) {
                if let Some(id) = parse_cgroup_session_id(&cgroup) {
                    return id;
                }
            }
            if let Ok(raw_sid) = std::fs::read_to_string(format!("/proc/{}/sessionid", pid)) {
                if let Ok(id) = raw_sid.trim().parse::<u32>() {
                    if id != u32::MAX {
                        return id;
                    }
                }
            }
        }
        if let Ok(out) = std::process::Command::new("loginctl")
            .args(["list-sessions", "--no-legend"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let uid_str = uid.to_string();
                for line in text.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 2 && parts[1] == uid_str {
                        if let Ok(id) = parts[0].parse::<u32>() {
                            return id;
                        }
                    }
                }
            }
        }
        uid
    }

    fn parse_cgroup_session_id(cgroup: &str) -> Option<u32> {
        for segment in cgroup.split('/') {
            if let Some(rest) = segment.strip_prefix("session-") {
                if let Some(id_str) = rest.strip_suffix(".scope") {
                    if let Ok(id) = id_str.parse::<u32>() {
                        return Some(id);
                    }
                }
            }
        }
        None
    }

    fn peer_from_cred(cred: UnixPeerCred) -> VerifiedIpcPeer {
        VerifiedIpcPeer {
            pid: cred.pid,
            session_id: resolve_unix_session_id(cred.pid, cred.uid),
            user_sid: cred.uid.to_string(),
            group_sids: resolve_unix_groups_for_uid(cred.uid, cred.gid),
        }
    }

    /// Run the Unix domain socket accept loop until `shutdown` is cancelled.
    pub async fn run_unix_socket_server<F, Fut>(
        pipe_name: String,
        handler: Arc<F>,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<(), AgentError>
    where
        F: Fn(VerifiedIpcPeer, HelperToAgent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<AgentToHelper>> + Send + 'static,
    {
        // Use mode 0o666 so unprivileged kid user sessions can connect;
        // peer identity is strictly verified via kernel `peer_cred()` (never trusted from JSON).
        let server = UnixAgentIpc::create_server_with_mode(&pipe_name, 0o666)
            .map_err(AgentError::Ipc)?
            .into_tokio()
            .map_err(AgentError::Ipc)?;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                res = server.accept() => {
                    let (stream, cred) = res.map_err(AgentError::Ipc)?;
                    let peer = peer_from_cred(cred);
                    let h = handler.clone();
                    tokio::spawn(async move {
                        if let Err(e) = serve_ipc_stream(stream, peer, h).await {
                            tracing::debug!(error = %e, "Helper Unix IPC session closed");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}
