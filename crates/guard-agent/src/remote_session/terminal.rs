use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::thread;
use tether_core::{ClientMessage, WireFrame};
use tokio::sync::mpsc;

pub struct PtySession {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
}

pub struct TerminalManager {
    sessions: HashMap<u32, PtySession>,
}

impl Default for TerminalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    pub fn open(
        &mut self,
        session_id: u32,
        requested_shell: Option<String>,
        cols: u16,
        rows: u16,
        control_tx: mpsc::Sender<WireFrame>,
        raw_out_tx: mpsc::Sender<WireFrame>,
    ) -> Result<String, String> {
        self.close(session_id);

        let shell_cmd = resolve_shell(requested_shell.as_deref());
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.clamp(5, 200),
                cols: cols.clamp(20, 400),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("Failed to open PTY: {}", e))?;

        let mut cmd = CommandBuilder::new(&shell_cmd);
        #[cfg(windows)]
        if shell_cmd.eq_ignore_ascii_case("powershell.exe") {
            cmd.arg("-NoLogo");
        }
        #[cfg(not(windows))]
        {
            cmd.env("TERM", "xterm-256color");
            cmd.env("COLORTERM", "truecolor");
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("Failed to spawn '{}': {}", shell_cmd, e))?;

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("Failed to clone PTY reader: {}", e))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| format!("Failed to take PTY writer: {}", e))?;

        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let frame = WireFrame::terminal_data(session_id, &buf[..n]);
                        if raw_out_tx.blocking_send(frame).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if let Ok(closed) = WireFrame::control(&ClientMessage::TermClosed {
                session_id,
                reason: "Shell process exited".to_string(),
            }) {
                let _ = control_tx.blocking_send(closed);
            }
        });

        self.sessions.insert(
            session_id,
            PtySession {
                master: pair.master,
                writer,
                child,
            },
        );
        Ok(shell_cmd)
    }

    pub fn write_input(&mut self, session_id: u32, data: &[u8]) -> Result<(), String> {
        let sess = self
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| format!("Terminal session {} not open", session_id))?;
        sess.writer
            .write_all(data)
            .map_err(|e| format!("PTY write error: {}", e))?;
        let _ = sess.writer.flush();
        Ok(())
    }

    pub fn resize(&mut self, session_id: u32, cols: u16, rows: u16) -> Result<(), String> {
        let sess = self
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| format!("Terminal session {} not open", session_id))?;
        sess.master
            .resize(PtySize {
                rows: rows.clamp(5, 200),
                cols: cols.clamp(20, 400),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("PTY resize failed: {}", e))
    }

    pub fn close(&mut self, session_id: u32) {
        if let Some(mut sess) = self.sessions.remove(&session_id) {
            let _ = sess.child.kill();
            let _ = sess.child.wait();
        }
    }

    pub fn close_all(&mut self) {
        let ids: Vec<u32> = self.sessions.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
    }
}

impl Drop for TerminalManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn resolve_shell(requested: Option<&str>) -> String {
    #[cfg(windows)]
    {
        match requested.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("cmd") | Some("cmd.exe") => "cmd.exe".to_string(),
            Some("pwsh") | Some("pwsh.exe") => "pwsh.exe".to_string(),
            _ => "powershell.exe".to_string(),
        }
    }
    #[cfg(not(windows))]
    {
        use std::path::Path;
        let requested_norm = requested.map(|s| s.trim().to_ascii_lowercase());
        let candidates: Vec<String> = match requested_norm.as_deref() {
            Some("sh") | Some("/bin/sh") => vec!["/bin/sh".to_string()],
            Some("zsh") | Some("/bin/zsh") | Some("/usr/bin/zsh") => vec![
                "/bin/zsh".to_string(),
                "/usr/bin/zsh".to_string(),
                "/bin/bash".to_string(),
                "/bin/sh".to_string(),
            ],
            Some("bash") | Some("/bin/bash") | Some("/usr/bin/bash") => vec![
                "/bin/bash".to_string(),
                "/usr/bin/bash".to_string(),
                "/bin/sh".to_string(),
            ],
            _ => {
                let mut list = Vec::new();
                if let Ok(env_shell) = std::env::var("SHELL") {
                    if !env_shell.trim().is_empty() {
                        list.push(env_shell);
                    }
                }
                list.push("/bin/bash".to_string());
                list.push("/usr/bin/bash".to_string());
                list.push("/bin/sh".to_string());
                list
            }
        };
        for cand in candidates {
            if Path::new(&cand).exists() {
                return cand;
            }
        }
        "/bin/sh".to_string()
    }
}
