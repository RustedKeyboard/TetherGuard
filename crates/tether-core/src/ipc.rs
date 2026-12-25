use std::path::{Path, PathBuf};

/// Platform-neutral IPC abstraction for local agent-to-helper communication.
pub trait AgentIpc {
    type Server;
    type Client;

    fn create_server(pipe_name: &str) -> Result<Self::Server, String>;
    fn connect_client(pipe_name: &str) -> Result<Self::Client, String>;
}

/// Normalize a Windows Named Pipe name (e.g., `\\.\pipe\TetherGuardHelperV1`) or bare name
/// into a safe Unix domain socket path under `/run/tetherguard/`.
/// Absolute Unix paths (starting with `/`) are preserved as-is.
pub fn normalize_unix_socket_path(endpoint: &str) -> PathBuf {
    let trimmed = endpoint.trim();
    if trimmed.starts_with('/') {
        return PathBuf::from(trimmed);
    }
    let stripped = trimmed
        .strip_prefix(r"\\.\pipe\")
        .or_else(|| trimmed.strip_prefix("//./pipe/"))
        .unwrap_or(trimmed);
    let sanitized: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = sanitized.trim_matches('.');
    let file_base = if base.is_empty() {
        "tetherguard-helper"
    } else {
        base
    };
    let file_name = if file_base.ends_with(".sock") {
        file_base.to_string()
    } else {
        format!("{}.sock", file_base)
    };
    Path::new("/run/tetherguard").join(file_name)
}

#[cfg(unix)]
pub use unix_impl::{
    connect_unix_async, TokioUnixIpcServer, UnixAgentIpc, UnixIpcServer, UnixPeerCred,
};

#[cfg(target_os = "linux")]
pub type LinuxAgentIpc = UnixAgentIpc;

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};

    /// Kernel-verified peer credentials extracted from a connected Unix domain socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UnixPeerCred {
        pub pid: u32,
        pub uid: u32,
        pub gid: u32,
    }

    /// Blocking Unix domain socket IPC server that cleans up its socket file on drop.
    pub struct UnixIpcServer {
        listener: StdUnixListener,
        socket_path: PathBuf,
    }

    impl UnixIpcServer {
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        pub fn accept(&self) -> Result<StdUnixStream, String> {
            let (stream, _addr) = self
                .listener
                .accept()
                .map_err(|e| format!("Failed to accept on {}: {}", self.socket_path.display(), e))?;
            Ok(stream)
        }

        /// Convert this bound server into a non-blocking Tokio Unix domain socket listener.
        pub fn into_tokio(self) -> Result<TokioUnixIpcServer, String> {
            self.listener
                .set_nonblocking(true)
                .map_err(|e| format!("Failed to set nonblocking on {}: {}", self.socket_path.display(), e))?;
            let path = self.socket_path.clone();
            // Disarm drop cleanup on self by taking ownership via ManuallyDrop after reading listener.
            let std_listener = unsafe { std::ptr::read(&self.listener) };
            std::mem::forget(self);
            let tokio_listener = tokio::net::UnixListener::from_std(std_listener)
                .map_err(|e| format!("Failed to create Tokio UnixListener for {}: {}", path.display(), e))?;
            Ok(TokioUnixIpcServer {
                listener: tokio_listener,
                socket_path: path,
            })
        }
    }

    impl Drop for UnixIpcServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    /// Async Tokio Unix domain socket IPC server that verifies peer UID/GID/PID and cleans up on drop.
    pub struct TokioUnixIpcServer {
        listener: tokio::net::UnixListener,
        socket_path: PathBuf,
    }

    impl TokioUnixIpcServer {
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        pub async fn accept(&self) -> Result<(tokio::net::UnixStream, UnixPeerCred), String> {
            let (stream, _addr) = self
                .listener
                .accept()
                .await
                .map_err(|e| format!("Failed to accept on {}: {}", self.socket_path.display(), e))?;
            let cred = stream
                .peer_cred()
                .map_err(|e| format!("Failed to read peer credentials on {}: {}", self.socket_path.display(), e))?;
            let pid = cred.pid().unwrap_or(0).max(0) as u32;
            Ok((
                stream,
                UnixPeerCred {
                    pid,
                    uid: cred.uid(),
                    gid: cred.gid(),
                },
            ))
        }
    }

    impl Drop for TokioUnixIpcServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    /// Unix domain socket implementation of `AgentIpc`.
    pub struct UnixAgentIpc;

    impl UnixAgentIpc {
        pub fn create_server_with_mode(endpoint: &str, mode: u32) -> Result<UnixIpcServer, String> {
            let path = normalize_unix_socket_path(endpoint);
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!("Failed to create IPC dir {}: {}", parent.display(), e)
                    })?;
                    let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
                }
            }
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| {
                    format!("Failed to remove stale socket {}: {}", path.display(), e)
                })?;
            }
            let listener = StdUnixListener::bind(&path)
                .map_err(|e| format!("Failed to bind {}: {}", path.display(), e))?;
            if let Err(e) =
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            {
                let _ = std::fs::remove_file(&path);
                return Err(format!(
                    "Failed to set permissions {:o} on {}: {}",
                    mode,
                    path.display(),
                    e
                ));
            }
            Ok(UnixIpcServer {
                listener,
                socket_path: path,
            })
        }
    }

    impl AgentIpc for UnixAgentIpc {
        type Server = UnixIpcServer;
        type Client = StdUnixStream;

        fn create_server(pipe_name: &str) -> Result<Self::Server, String> {
            Self::create_server_with_mode(pipe_name, 0o660)
        }

        fn connect_client(pipe_name: &str) -> Result<Self::Client, String> {
            let path = normalize_unix_socket_path(pipe_name);
            StdUnixStream::connect(&path)
                .map_err(|e| format!("Failed to connect to {}: {}", path.display(), e))
        }
    }

    pub async fn connect_unix_async(endpoint: &str) -> Result<tokio::net::UnixStream, String> {
        let path = normalize_unix_socket_path(endpoint);
        tokio::net::UnixStream::connect(&path)
            .await
            .map_err(|e| format!("Failed to connect to {}: {}", path.display(), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_pipe_and_unix_paths() {
        assert_eq!(
            normalize_unix_socket_path(r"\\.\pipe\TetherGuardHelperV1"),
            PathBuf::from("/run/tetherguard/TetherGuardHelperV1.sock")
        );
        assert_eq!(
            normalize_unix_socket_path("custom-helper"),
            PathBuf::from("/run/tetherguard/custom-helper.sock")
        );
        assert_eq!(
            normalize_unix_socket_path("custom-helper.sock"),
            PathBuf::from("/run/tetherguard/custom-helper.sock")
        );
        assert_eq!(
            normalize_unix_socket_path("/tmp/tg-test.sock"),
            PathBuf::from("/tmp/tg-test.sock")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_ipc_round_trip_and_peer_cred() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock_path = std::env::temp_dir().join(format!(
            "tetherguard-ipc-test-{}.sock",
            std::process::id()
        ));
        let endpoint = sock_path.to_string_lossy().to_string();
        let server = UnixAgentIpc::create_server_with_mode(&endpoint, 0o600)
            .expect("bind unix ipc server")
            .into_tokio()
            .expect("convert to tokio");

        let client_ep = endpoint.clone();
        let client_task = tokio::spawn(async move {
            let mut client = connect_unix_async(&client_ep).await.expect("connect");
            client.write_all(b"ping").await.expect("write ping");
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await.expect("read pong");
            assert_eq!(&buf, b"pong");
        });

        let (mut conn, cred) = server.accept().await.expect("accept");
        assert!(cred.pid > 0);
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"ping");
        conn.write_all(b"pong").await.expect("write pong");
        client_task.await.expect("client task");
        drop(server);
        assert!(!sock_path.exists());
    }
}
