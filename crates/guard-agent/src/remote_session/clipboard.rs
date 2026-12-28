use std::io::Write;
use std::process::{Command, Stdio};

pub const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn validate_clipboard_text(text: &str) -> Result<&str, String> {
    if text.len() > MAX_CLIPBOARD_BYTES {
        return Err(format!(
            "Clipboard payload exceeds maximum size of {} bytes",
            MAX_CLIPBOARD_BYTES
        ));
    }
    Ok(text)
}

pub fn get_clipboard_text() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(crate::platform::windows::windows_system32_exe(
            r"WindowsPowerShell\v1.0\powershell.exe",
        ));
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $c = Get-Clipboard -Raw; if ($null -ne $c) { [Console]::Out.Write($c) }",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
        let out = cmd
            .output()
            .map_err(|e| format!("Failed to read Windows clipboard: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "Get-Clipboard failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
        if s.len() > MAX_CLIPBOARD_BYTES {
            s.truncate(MAX_CLIPBOARD_BYTES);
            while !s.is_char_boundary(s.len()) {
                s.pop();
            }
        }
        Ok(s)
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("pbpaste")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("Failed to invoke pbpaste: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "pbpaste failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
        if s.len() > MAX_CLIPBOARD_BYTES {
            s.truncate(MAX_CLIPBOARD_BYTES);
            while !s.is_char_boundary(s.len()) {
                s.pop();
            }
        }
        Ok(s)
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-o", "-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--output"]),
        ];
        let mut last_err = String::new();
        for (bin, args) in candidates {
            match Command::new(bin)
                .args(*args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
            {
                Ok(out) if out.status.success() => {
                    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
                    if s.len() > MAX_CLIPBOARD_BYTES {
                        s.truncate(MAX_CLIPBOARD_BYTES);
                        while !s.is_char_boundary(s.len()) {
                            s.pop();
                        }
                    }
                    return Ok(s);
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(format!(
            "Clipboard read unavailable (install wl-clipboard, xclip, or xsel in a graphical session): {}",
            last_err
        ))
    }
}

pub fn set_clipboard_text(text: &str) -> Result<(), String> {
    let valid = validate_clipboard_text(text)?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(crate::platform::windows::windows_system32_exe(
            r"WindowsPowerShell\v1.0\powershell.exe",
        ));
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::InputEncoding=[System.Text.Encoding]::UTF8; $t=[Console]::In.ReadToEnd(); Set-Clipboard -Value $t",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to launch clipboard writer: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(valid.as_bytes())
                .map_err(|e| format!("Failed writing clipboard text: {}", e))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("Clipboard writer wait failed: {}", e))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "Set-Clipboard failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to invoke pbcopy: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(valid.as_bytes())
                .map_err(|e| format!("Failed writing to pbcopy: {}", e))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("pbcopy wait failed: {}", e))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "pbcopy failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-i", "-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        let mut last_err = String::new();
        for (bin, args) in candidates {
            match Command::new(bin)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(valid.as_bytes());
                    }
                    if let Ok(out) = child.wait_with_output() {
                        if out.status.success() {
                            return Ok(());
                        }
                        last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(format!(
            "Clipboard write unavailable (install wl-clipboard, xclip, or xsel in a graphical session): {}",
            last_err
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_size_cap_enforced() {
        assert!(validate_clipboard_text("hello world").is_ok());
        let oversized = "A".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert!(validate_clipboard_text(&oversized).is_err());
    }
}
