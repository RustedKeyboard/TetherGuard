use tether_core::ScriptShell;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
static SCRIPT_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct ScriptExecOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
}

fn read_capped<R: Read>(mut reader: R, limit: usize) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < limit {
                    let take = n.min(limit - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let mut out = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        out.push_str("\n[output truncated at 256 KiB]");
    }
    out
}

pub fn execute_script_blocking(
    shell: ScriptShell,
    script: &str,
    timeout_secs: u64,
) -> ScriptExecOutput {
    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.clamp(5, 600));
    let seq = SCRIPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let ext = match shell {
        ScriptShell::Powershell => "ps1",
        ScriptShell::Cmd => "cmd",
        ScriptShell::Bash => "sh",
        ScriptShell::Sh => "sh",
    };
    let tmp_path: PathBuf = std::env::temp_dir().join(format!(
        "tether_job_{}_{}.{}",
        std::process::id(),
        seq,
        ext
    ));

    let script_contents = match shell {
        ScriptShell::Cmd => format!("@echo off\r\n{}\r\n", script.replace("\r\n", "\n").replace('\n', "\r\n")),
        _ => script.to_string(),
    };

    if let Err(e) = fs::write(&tmp_path, script_contents.as_bytes()) {
        return ScriptExecOutput {
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Failed to stage temporary script: {}", e),
            duration_ms: started.elapsed().as_millis() as u64,
            timed_out: false,
        };
    }

    let mut cmd = match shell {
        ScriptShell::Powershell => {
            let bin = if cfg!(windows) { "powershell" } else { "pwsh" };
            let mut c = Command::new(bin);
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ]);
            c.arg(&tmp_path);
            c
        }
        ScriptShell::Cmd => {
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(&tmp_path);
            c
        }
        ScriptShell::Bash => {
            let mut c = Command::new("bash");
            c.arg(&tmp_path);
            c
        }
        ScriptShell::Sh => {
            let mut c = Command::new("sh");
            c.arg(&tmp_path);
            c
        }
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return ScriptExecOutput {
                exit_code: None,
                stdout: String::new(),
                stderr: format!("Failed to launch shell '{}': {}", shell.as_str(), e),
                duration_ms: started.elapsed().as_millis() as u64,
                timed_out: false,
            };
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        stdout_pipe
            .map(|r| read_capped(r, MAX_OUTPUT_BYTES))
            .unwrap_or_default()
    });
    let err_thread = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| read_capped(r, MAX_OUTPUT_BYTES))
            .unwrap_or_default()
    });

    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }

    let stdout = out_thread.join().unwrap_or_default();
    let mut stderr = err_thread.join().unwrap_or_default();
    if timed_out {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "Script terminated after exceeding {}s timeout.",
            timeout.as_secs()
        ));
    }

    let _ = fs::remove_file(&tmp_path);

    ScriptExecOutput {
        exit_code,
        stdout,
        stderr,
        duration_ms: started.elapsed().as_millis() as u64,
        timed_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_script_cleanly() {
        let (shell, script) = if cfg!(windows) {
            (ScriptShell::Cmd, "echo TETHER_SCRIPT_OK")
        } else {
            (ScriptShell::Sh, "echo TETHER_SCRIPT_OK")
        };
        let res = execute_script_blocking(shell, script, 15);
        assert!(!res.timed_out);
        assert_eq!(res.exit_code, Some(0));
        assert!(res.stdout.contains("TETHER_SCRIPT_OK"), "stdout={}", res.stdout);
    }
}
