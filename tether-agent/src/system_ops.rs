use tether_core::{PowerCommand, ProcessInfo, ServiceAction, ServiceInfo};
use std::process::Command;
use sysinfo::{Pid, ProcessesToUpdate, System};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn run_hidden(mut cmd: Command) -> std::io::Result<std::process::Output> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
}

pub fn validate_service_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid service name length".to_string());
    }
    if !trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@' | ' ')
    }) {
        return Err("Service name contains disallowed characters".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Service name cannot start with '-'".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn is_protected_pid(pid: u32) -> bool {
    pid == 0 || pid == 1 || pid == 4 || pid == std::process::id()
}

pub fn list_processes() -> Vec<ProcessInfo> {
    let Ok(mut sys) = System::new() else {
        return Vec::new();
    };
    sys.refresh_processes(ProcessesToUpdate::All, true);
    // Brief second sample improves CPU accuracy slightly without blocking noticeably.
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut list: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, proc_info)| ProcessInfo {
            pid: pid.as_u32(),
            name: proc_info.name().to_string_lossy().into_owned(),
            cpu_percent: (proc_info.cpu_usage() * 10.0).round() / 10.0,
            mem_bytes: proc_info.memory(),
            status: format!("{:?}", proc_info.status()),
        })
        .collect();

    list.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
    });
    list.truncate(250);
    list
}

pub fn kill_process(pid: u32) -> Result<String, String> {
    if is_protected_pid(pid) {
        return Err(format!(
            "Refusing to terminate protected system or agent PID {}",
            pid
        ));
    }
    let mut sys = System::new().map_err(|e| format!("Failed to initialize system info: {}", e))?;
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let target = Pid::from_u32(pid);
    let proc_ref = sys
        .process(target)
        .ok_or_else(|| format!("Process PID {} not found", pid))?;
    let name = proc_ref.name().to_string_lossy().into_owned();
    if proc_ref.kill() {
        Ok(format!("Terminated process '{}' (PID {})", name, pid))
    } else {
        Err(format!(
            "OS denied terminating '{}' (PID {}) — elevated privileges may be required",
            name, pid
        ))
    }
}

pub fn list_services() -> Result<Vec<ServiceInfo>, String> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-Service | Select-Object -First 250 Name,DisplayName,@{N='State';E={$_.Status.ToString()}},@{N='StartType';E={$_.StartType.ToString()}} | ConvertTo-Json -Compress",
        ]);
        let out = run_hidden(cmd).map_err(|e| format!("Failed to query services: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "Get-Service failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("Failed to parse service JSON: {}", e))?;
        let arr = match val {
            serde_json::Value::Array(a) => a,
            obj @ serde_json::Value::Object(_) => vec![obj],
            _ => Vec::new(),
        };
        let mut services: Vec<ServiceInfo> = arr
            .into_iter()
            .filter_map(|item| {
                let name = item.get("Name")?.as_str()?.to_string();
                let display_name = item
                    .get("DisplayName")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&name)
                    .to_string();
                let state = item
                    .get("State")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown")
                    .to_string();
                let start_type = item
                    .get("StartType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                Some(ServiceInfo {
                    name,
                    display_name,
                    state,
                    start_type,
                })
            })
            .collect();
        services.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(services)
    }

    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("launchctl");
        cmd.arg("list");
        let out = run_hidden(cmd).map_err(|e| format!("Failed to invoke launchctl: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "launchctl list failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut services = Vec::new();
        for line in stdout.lines().skip(1).take(250) {
            let mut parts = line.split_whitespace();
            let pid = parts.next().unwrap_or("-");
            let status = parts.next().unwrap_or("0");
            let label = match parts.next() {
                Some(l) if !l.is_empty() => l,
                _ => continue,
            };
            let state = if pid != "-" {
                format!("running (pid {})", pid)
            } else if status == "0" {
                "stopped".to_string()
            } else {
                format!("exited ({})", status)
            };
            services.push(ServiceInfo {
                name: label.to_string(),
                display_name: label.to_string(),
                state,
                start_type: "LaunchAgent".to_string(),
            });
        }
        return Ok(services);
    }

    #[cfg(target_os = "freebsd")]
    {
        let mut cmd = Command::new("service");
        cmd.arg("-e");
        let out = run_hidden(cmd).map_err(|e| format!("Failed to invoke FreeBSD service: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "service -e failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut services = Vec::new();
        for line in stdout.lines().take(250) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let name = std::path::Path::new(trimmed)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(trimmed)
                .to_string();
            services.push(ServiceInfo {
                name: name.clone(),
                display_name: trimmed.to_string(),
                state: "enabled".to_string(),
                start_type: "rc.d".to_string(),
            });
        }
        return Ok(services);
    }

    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
    {
        let mut cmd = Command::new("systemctl");
        cmd.args([
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--plain",
            "--no-legend",
        ]);
        match run_hidden(cmd) {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let mut services = Vec::new();
                for line in stdout.lines().take(250) {
                    let mut parts = line.split_whitespace();
                    let unit = match parts.next() {
                        Some(u) if !u.is_empty() => u,
                        _ => continue,
                    };
                    let _load = parts.next().unwrap_or("");
                    let active = parts.next().unwrap_or("unknown");
                    let sub = parts.next().unwrap_or("");
                    let desc: String = parts.collect::<Vec<_>>().join(" ");
                    let state = if sub.is_empty() {
                        active.to_string()
                    } else {
                        format!("{} ({})", active, sub)
                    };
                    services.push(ServiceInfo {
                        name: unit.to_string(),
                        display_name: if desc.is_empty() {
                            unit.to_string()
                        } else {
                            desc
                        },
                        state,
                        start_type: "systemd".to_string(),
                    });
                }
                return Ok(services);
            }
            _ => {
                // Alpine / OpenRC fallback when systemd is not present.
                let mut rc = Command::new("rc-service");
                rc.arg("--list");
                let out = run_hidden(rc).map_err(|e| {
                    format!("Neither systemctl nor rc-service is available: {}", e)
                })?;
                if !out.status.success() {
                    return Err(format!(
                        "rc-service --list failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                let services: Vec<ServiceInfo> = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .take(250)
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| {
                        let name = l.trim().to_string();
                        ServiceInfo {
                            display_name: name.clone(),
                            name,
                            state: "openrc".to_string(),
                            start_type: "OpenRC".to_string(),
                        }
                    })
                    .collect();
                return Ok(services);
            }
        }
    }
}

pub fn control_service(name: &str, action: ServiceAction) -> Result<String, String> {
    let safe_name = validate_service_name(name)?;
    #[cfg(windows)]
    {
        let ps_cmd = match action {
            ServiceAction::Start => "Start-Service",
            ServiceAction::Stop => "Stop-Service",
            ServiceAction::Restart => "Restart-Service",
        };
        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("{} -Name '{}' -ErrorAction Stop", ps_cmd, safe_name),
        ]);
        let out = run_hidden(cmd).map_err(|e| format!("Failed to control service: {}", e))?;
        if out.status.success() {
            Ok(format!("Service '{}' {} succeeded", safe_name, action.as_str()))
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() {
                format!("Service '{}' {} failed (admin privileges may be required)", safe_name, action.as_str())
            } else {
                err
            })
        }
    }

    #[cfg(target_os = "macos")]
    {
        let verb = match action {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => {
                let mut stop = Command::new("launchctl");
                stop.args(["stop", &safe_name]);
                let _ = run_hidden(stop);
                "start"
            }
        };
        let mut cmd = Command::new("launchctl");
        cmd.args([verb, &safe_name]);
        let out = run_hidden(cmd).map_err(|e| format!("Failed to invoke launchctl: {}", e))?;
        if out.status.success() {
            return Ok(format!("Service '{}' {} succeeded", safe_name, action.as_str()));
        } else {
            return Err(format!(
                "launchctl {} '{}' failed: {}",
                verb,
                safe_name,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        let verb = action.as_str();
        let mut cmd = Command::new("service");
        cmd.args([&safe_name, verb]);
        let out = run_hidden(cmd).map_err(|e| format!("Failed to invoke service: {}", e))?;
        if out.status.success() {
            return Ok(format!("Service '{}' {} succeeded", safe_name, verb));
        } else {
            return Err(format!(
                "service {} {} failed: {}",
                safe_name,
                verb,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
    {
        let verb = action.as_str();
        let mut cmd = Command::new("systemctl");
        cmd.args([verb, &safe_name]);
        match run_hidden(cmd) {
            Ok(out) if out.status.success() => {
                Ok(format!("Service '{}' {} succeeded", safe_name, verb))
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(if err.is_empty() {
                    format!(
                        "systemctl {} '{}' failed (root/sudo may be required)",
                        verb, safe_name
                    )
                } else {
                    err
                })
            }
            Err(_) => {
                let mut rc = Command::new("rc-service");
                rc.args([&safe_name, verb]);
                let out = run_hidden(rc)
                    .map_err(|e| format!("Failed to invoke systemctl or rc-service: {}", e))?;
                if out.status.success() {
                    Ok(format!("Service '{}' {} succeeded (OpenRC)", safe_name, verb))
                } else {
                    Err(format!(
                        "rc-service {} {} failed: {}",
                        safe_name,
                        verb,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))
                }
            }
        }
    }
}

pub fn execute_power_action(action: PowerCommand) -> Result<String, String> {
    #[cfg(windows)]
    {
        let cmd = match action {
            PowerCommand::Reboot => {
                let mut c = Command::new("shutdown");
                c.args(["/r", "/t", "5", "/c", "Initiated by Tether"]);
                c
            }
            PowerCommand::Shutdown => {
                let mut c = Command::new("shutdown");
                c.args(["/s", "/t", "5", "/c", "Initiated by Tether"]);
                c
            }
            PowerCommand::Lock => {
                let mut c = Command::new("rundll32.exe");
                c.args(["user32.dll,LockWorkStation"]);
                c
            }
        };
        let out = run_hidden(cmd).map_err(|e| format!("Power command failed: {}", e))?;
        if out.status.success() {
            Ok(format!("Power action '{}' initiated", action.as_str()))
        } else {
            Err(format!(
                "Power action '{}' failed: {}",
                action.as_str(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    #[cfg(target_os = "macos")]
    {
        let cmd = match action {
            PowerCommand::Reboot => {
                let mut c = Command::new("shutdown");
                c.args(["-r", "now"]);
                c
            }
            PowerCommand::Shutdown => {
                let mut c = Command::new("shutdown");
                c.args(["-h", "now"]);
                c
            }
            PowerCommand::Lock => {
                let mut c = Command::new("pmset");
                c.arg("displaysleepnow");
                c
            }
        };
        let out = run_hidden(cmd).map_err(|e| format!("Power command failed: {}", e))?;
        if out.status.success() {
            return Ok(format!("Power action '{}' initiated", action.as_str()));
        } else {
            return Err(format!(
                "Power action '{}' failed: {}",
                action.as_str(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        let cmd = match action {
            PowerCommand::Reboot => {
                let mut c = Command::new("shutdown");
                c.args(["-r", "now"]);
                c
            }
            PowerCommand::Shutdown => {
                let mut c = Command::new("shutdown");
                c.args(["-p", "now"]);
                c
            }
            PowerCommand::Lock => {
                return Err("Screen lock is not applicable on headless FreeBSD servers".to_string());
            }
        };
        let out = run_hidden(cmd).map_err(|e| format!("Power command failed: {}", e))?;
        if out.status.success() {
            return Ok(format!("Power action '{}' initiated", action.as_str()));
        } else {
            return Err(format!(
                "Power action '{}' failed: {}",
                action.as_str(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
    {
        let (primary, fallback): (Command, Option<Command>) = match action {
            PowerCommand::Reboot => {
                let mut c = Command::new("systemctl");
                c.arg("reboot");
                (c, Some(Command::new("reboot")))
            }
            PowerCommand::Shutdown => {
                let mut c = Command::new("systemctl");
                c.arg("poweroff");
                (c, Some(Command::new("poweroff")))
            }
            PowerCommand::Lock => {
                let mut c = Command::new("loginctl");
                c.arg("lock-session");
                (c, None)
            }
        };
        let out = match run_hidden(primary) {
            Ok(o) => o,
            Err(e) => match fallback {
                Some(fb) => run_hidden(fb)
                    .map_err(|e2| format!("Power command failed ({} / {})", e, e2))?,
                None => return Err(format!("Power command failed: {}", e)),
            },
        };
        if out.status.success() {
            Ok(format!("Power action '{}' initiated", action.as_str()))
        } else {
            Err(format!(
                "Power action '{}' failed: {}",
                action.as_str(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_and_service_name_safety_guards() {
        assert!(is_protected_pid(0));
        assert!(is_protected_pid(1));
        assert!(is_protected_pid(4));
        assert!(is_protected_pid(std::process::id()));
        assert!(kill_process(std::process::id()).is_err());

        assert!(validate_service_name("nginx.service").is_ok());
        assert!(validate_service_name("Spooler").is_ok());
        assert!(validate_service_name("nginx; rm -rf /").is_err());
        assert!(validate_service_name("$(whoami)").is_err());
        assert!(validate_service_name("-rf").is_err());
    }
}
