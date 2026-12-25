use crate::error::AgentError;
use crate::platform::{
    compute_file_sha256_streaming, is_vpn_or_tunnel_interface_name, scan_downloads_dir,
    ActiveSession, DownloadedFileInfo, HostBootInfo, HostPlatform, NetworkInterfaceInfo,
    RunningProcess,
};
use guard_policy::{DiscoveredAccount, HardwareCurfewActions};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct NativeHostPlatform {
    machine_id: String,
}

impl NativeHostPlatform {
    pub fn new(machine_id: impl Into<String>) -> Self {
        Self {
            machine_id: machine_id.into(),
        }
    }
}

/// Parse `/etc/group` into `(user -> group_names, gid -> group_name)` maps.
fn parse_etc_group(content: &str) -> (HashMap<String, Vec<String>>, HashMap<u32, String>) {
    let mut user_groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut gid_names: HashMap<u32, String> = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let group_name = parts[0].trim().to_string();
        if let Ok(gid) = parts[2].trim().parse::<u32>() {
            gid_names.insert(gid, group_name.clone());
        }
        for member in parts[3].split(',').map(str::trim).filter(|m| !m.is_empty()) {
            user_groups
                .entry(member.to_string())
                .or_default()
                .push(group_name.clone());
        }
    }
    (user_groups, gid_names)
}

fn is_privileged_linux_group(group: &str) -> bool {
    matches!(group, "root" | "sudo" | "wheel" | "admin")
}

fn parse_linux_accounts(
    passwd_content: &str,
    group_content: &str,
    machine_id: &str,
) -> Vec<DiscoveredAccount> {
    let (user_groups, gid_names) = parse_etc_group(group_content);
    let mut out = Vec::new();
    for line in passwd_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let username = parts[0].trim();
        let Ok(uid) = parts[2].trim().parse::<u32>() else {
            continue;
        };
        let primary_gid = parts[3].trim().parse::<u32>().ok();
        if !(1000..60000).contains(&uid) {
            continue;
        }
        let mut group_set: HashSet<String> = HashSet::new();
        if let Some(pgid) = primary_gid {
            if let Some(gname) = gid_names.get(&pgid) {
                group_set.insert(gname.clone());
            }
        }
        if let Some(extra) = user_groups.get(username) {
            for g in extra {
                group_set.insert(g.clone());
            }
        }
        let mut group_sids: Vec<String> = group_set.into_iter().collect();
        group_sids.sort();
        let is_admin =
            uid == 0 || group_sids.iter().any(|g| is_privileged_linux_group(g.as_str()));
        out.push(DiscoveredAccount {
            sid: uid.to_string(),
            username: username.to_string(),
            machine_id: machine_id.to_string(),
            is_admin,
            group_sids,
        });
    }
    out
}

impl HostPlatform for NativeHostPlatform {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError> {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
        Ok(parse_linux_accounts(&passwd, &group, &self.machine_id))
    }

    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError> {
        let accounts = self.list_local_accounts()?;
        let mut out = Vec::new();
        if let Ok(cmd_out) = std::process::Command::new("loginctl")
            .args(["list-sessions", "--no-legend"])
            .output()
        {
            if cmd_out.status.success() {
                let text = String::from_utf8_lossy(&cmd_out.stdout);
                for (idx, line) in text.lines().enumerate() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() < 3 {
                        continue;
                    }
                    let session_id = parts[0].parse::<u32>().unwrap_or((idx + 1) as u32);
                    let uid = parts[1];
                    let username = parts[2];
                    if uid == "0" || username == "root" {
                        continue;
                    }
                    let account = accounts
                        .iter()
                        .find(|a| a.sid == uid || a.username == username)
                        .cloned()
                        .unwrap_or_else(|| DiscoveredAccount {
                            sid: uid.to_string(),
                            username: username.to_string(),
                            machine_id: self.machine_id.clone(),
                            is_admin: false,
                            group_sids: Vec::new(),
                        });
                    out.push(ActiveSession {
                        session_id,
                        account,
                        is_console_active: parts.get(3).map(|s| s.starts_with("seat")).unwrap_or(false),
                        is_locked: false,
                    });
                }
            }
        }
        Ok(out)
    }

    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError> {
        let mut sys = sysinfo::System::new().map_err(|e| AgentError::Platform(e.to_string()))?;
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut exe_by_pid: HashMap<u32, String> = HashMap::new();
        let mut out = Vec::new();
        for (pid, proc_info) in sys.processes() {
            if let Some(exe) = proc_info.exe() {
                let raw_pid = pid.as_u32();
                let exe_str = exe.to_string_lossy().into_owned();
                exe_by_pid.insert(raw_pid, exe_str.clone());
                let is_removable_drive =
                    exe_str.starts_with("/media/") || exe_str.starts_with("/run/media/");
                let uid = proc_info.user_id().map(|id| id.to_string());
                let parent_pid = proc_info.parent().map(|p| p.as_u32());
                let cmdline = {
                    let parts: Vec<String> = proc_info
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if parts.is_empty() {
                        None
                    } else {
                        Some(parts.join(" "))
                    }
                };
                out.push(RunningProcess {
                    pid: raw_pid,
                    session_id: 0,
                    owner_sid: uid,
                    exe_path: exe_str,
                    is_removable_drive,
                    parent_pid,
                    parent_exe_path: None,
                    cmdline,
                });
            }
        }
        for proc_entry in &mut out {
            if let Some(ppid) = proc_entry.parent_pid {
                proc_entry.parent_exe_path = exe_by_pid.get(&ppid).cloned();
            }
        }
        Ok(out)
    }

    fn compute_file_sha256(&self, path: &Path) -> Result<Option<String>, AgentError> {
        compute_file_sha256_streaming(path)
    }

    fn verify_authenticode_publisher(&self, _path: &Path) -> Option<String> {
        None
    }

    fn request_graceful_close(&self, pid: u32) -> Result<bool, AgentError> {
        if pid == std::process::id() {
            return Err(AgentError::Platform(
                "Refusing to close self process".to_string(),
            ));
        }
        let ok = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        Ok(ok)
    }

    fn terminate_process(&self, pid: u32) -> Result<(), AgentError> {
        if pid == std::process::id() {
            return Err(AgentError::Platform(
                "Refusing to terminate self process".to_string(),
            ));
        }
        let mut sys = sysinfo::System::new().map_err(|e| AgentError::Platform(e.to_string()))?;
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        if let Some(proc_info) = sys.process(sysinfo::Pid::from_u32(pid)) {
            if proc_info.kill() {
                return Ok(());
            }
        }
        Err(AgentError::Platform(format!(
            "Process {} could not be terminated",
            pid
        )))
    }

    fn lock_session(&self, _session_id: u32) -> Result<(), AgentError> {
        let _ = std::process::Command::new("loginctl")
            .arg("lock-session")
            .status();
        Ok(())
    }

    fn apply_hardware_curfew(
        &self,
        _session_id: u32,
        _actions: HardwareCurfewActions,
    ) -> Result<(), AgentError> {
        Ok(())
    }

    fn flush_dns_cache(&self) -> Result<(), AgentError> {
        let _ = std::process::Command::new("resolvectl")
            .arg("flush-caches")
            .status();
        Ok(())
    }

    fn set_system_dns(&self, dns_addrs: &[IpAddr]) -> Result<(), AgentError> {
        if let Some(ip) = dns_addrs.first() {
            let _ = std::process::Command::new("resolvectl")
                .args(["dns", "lo", &ip.to_string()])
                .status();
        }
        Ok(())
    }

    fn restore_fallback_dns(&self, fallback_addrs: &[IpAddr]) -> Result<(), AgentError> {
        if let Some(ip) = fallback_addrs.first() {
            let _ = std::process::Command::new("resolvectl")
                .args(["dns", "lo", &ip.to_string()])
                .status();
        }
        Ok(())
    }

    fn list_network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, AgentError> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
            return Ok(out);
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "lo" {
                continue;
            }
            let base = entry.path();
            let oper = std::fs::read_to_string(base.join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let is_up = oper != "down";
            let has_tun_flags = base.join("tun_flags").exists();
            let is_vpn = has_tun_flags || is_vpn_or_tunnel_interface_name(&name, &name);
            out.push(NetworkInterfaceInfo {
                name: name.clone(),
                description: if has_tun_flags {
                    format!("{} (TUN/TAP)", name)
                } else {
                    name
                },
                is_up,
                is_vpn_or_tunnel: is_vpn,
            });
        }
        Ok(out)
    }

    fn host_boot_info(&self) -> Result<HostBootInfo, AgentError> {
        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let lower = cmdline.to_ascii_lowercase();
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        let safe_mode = tokens.iter().any(|t| {
            *t == "single"
                || *t == "1"
                || *t == "emergency"
                || *t == "rescue"
                || t.starts_with("init=/bin/sh")
                || t.starts_with("init=/bin/bash")
                || *t == "systemd.unit=rescue.target"
                || *t == "systemd.unit=emergency.target"
        });
        Ok(HostBootInfo {
            safe_mode,
            safe_mode_detail: if safe_mode {
                Some("Linux single-user / rescue boot detected".to_string())
            } else {
                None
            },
            uptime_secs: sysinfo::System::uptime().unwrap_or(0),
        })
    }

    fn list_user_downloads(
        &self,
        _user_sid: &str,
        username: &str,
        extensions: &[String],
    ) -> Result<Vec<DownloadedFileInfo>, AgentError> {
        let clean = username.trim();
        if clean.is_empty() || clean.contains('/') || clean.contains("..") {
            return Ok(Vec::new());
        }
        let dir = std::path::PathBuf::from("/home")
            .join(clean)
            .join("Downloads");
        Ok(scan_downloads_dir(&dir, extensions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_and_group_and_detects_sudo_admins() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
parent:x:1000:1000:Parent:/home/parent:/bin/bash
kid1:x:1001:1001:Kid One:/home/kid1:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
";
        let group = "\
root:x:0:
sudo:x:27:parent
users:x:100:kid1,parent
";
        let accounts = parse_linux_accounts(passwd, group, "linux-box");
        assert_eq!(accounts.len(), 2);
        let parent = accounts.iter().find(|a| a.username == "parent").unwrap();
        assert_eq!(parent.sid, "1000");
        assert_eq!(parent.machine_id, "linux-box");
        assert!(parent.is_admin);
        assert!(parent.group_sids.contains(&"sudo".to_string()));

        let kid = accounts.iter().find(|a| a.username == "kid1").unwrap();
        assert_eq!(kid.sid, "1001");
        assert!(!kid.is_admin);
    }
}
