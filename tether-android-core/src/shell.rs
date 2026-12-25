use tether_core::{ClientMessage, ScriptShell, WireFrame};
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;

const MAX_OUTPUT_BYTES: usize = 256 * 1024;

fn resolve_shell_binary() -> &'static str {
    if cfg!(windows) {
        "cmd.exe"
    } else if Path::new("/system/bin/sh").exists() {
        "/system/bin/sh"
    } else {
        "sh"
    }
}

pub struct AndroidShellManager {
    sessions: HashMap<u32, mpsc::Sender<Vec<u8>>>,
}

impl AndroidShellManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    pub fn open(&mut self, session_id: u32, tx: mpsc::Sender<WireFrame>) {
        self.close(session_id);
        let shell_bin = resolve_shell_binary();
        let mut cmd = Command::new(shell_bin);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if let Ok(f) = WireFrame::control(&ClientMessage::TermError {
                    session_id,
                    error: format!("Failed to launch shell '{}': {}", shell_bin, e),
                }) {
                    let _ = tx.try_send(f);
                }
                return;
            }
        };

        let mut stdin = match child.stdin.take() {
            Some(s) => s,
            None => return,
        };
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();

        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
        self.sessions.insert(session_id, in_tx);

        if let Ok(opened) = WireFrame::control(&ClientMessage::TermOpened {
            session_id,
            shell: shell_bin.to_string(),
        }) {
            let _ = tx.try_send(opened);
        }

        // Write incoming keystrokes to shell stdin
        tokio::spawn(async move {
            while let Some(bytes) = in_rx.recv().await {
                if stdin.write_all(&bytes).await.is_err() {
                    break;
                }
                let _ = stdin.flush().await;
            }
        });

        // Stream stdout
        if let Some(mut out) = stdout.take() {
            let out_tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match out.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let frame = WireFrame::terminal_data(session_id, &buf[..n]);
                            if out_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // Stream stderr
        if let Some(mut err) = stderr.take() {
            let err_tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match err.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let frame = WireFrame::terminal_data(session_id, &buf[..n]);
                            if err_tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // Wait for child exit
        tokio::spawn(async move {
            let status = child.wait().await;
            let reason = match status {
                Ok(s) => format!("Shell exited ({})", s),
                Err(e) => format!("Shell terminated ({})", e),
            };
            if let Ok(closed) = WireFrame::control(&ClientMessage::TermClosed { session_id, reason })
            {
                let _ = tx.send(closed).await;
            }
        });
    }

    pub fn send_input(&self, session_id: u32, data: &[u8]) {
        if let Some(in_tx) = self.sessions.get(&session_id) {
            let _ = in_tx.try_send(data.to_vec());
        }
    }

    pub fn close(&mut self, session_id: u32) {
        self.sessions.remove(&session_id);
    }

    pub fn close_all(&mut self) {
        self.sessions.clear();
    }
}

pub async fn run_script(
    job_id: String,
    shell: ScriptShell,
    script: String,
    timeout_secs: u64,
) -> ClientMessage {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.clamp(5, 600));
    let mut cmd = match shell {
        ScriptShell::Cmd if cfg!(windows) => {
            let mut c = Command::new("cmd.exe");
            c.args(["/C", &script]);
            c
        }
        ScriptShell::Powershell if cfg!(windows) => {
            let mut c = Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
            c
        }
        _ => {
            let mut c = Command::new(resolve_shell_binary());
            c.args(["-c", &script]);
            c
        }
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => {
            let mut stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let mut stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            stdout.truncate(MAX_OUTPUT_BYTES);
            stderr.truncate(MAX_OUTPUT_BYTES);
            ClientMessage::ScriptResult {
                job_id,
                exit_code: out.status.code(),
                stdout,
                stderr,
                duration_ms: start.elapsed().as_millis() as u64,
                timed_out: false,
            }
        }
        Ok(Err(e)) => ClientMessage::ScriptResult {
            job_id,
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Failed to spawn shell: {}", e),
            duration_ms: start.elapsed().as_millis() as u64,
            timed_out: false,
        },
        Err(_) => ClientMessage::ScriptResult {
            job_id,
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Script timed out after {}s", timeout.as_secs()),
            duration_ms: start.elapsed().as_millis() as u64,
            timed_out: true,
        },
    }
}
