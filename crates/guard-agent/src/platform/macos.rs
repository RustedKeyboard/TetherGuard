use crate::error::AgentError;
use crate::platform::{
    compute_file_sha256_streaming, is_vpn_or_tunnel_interface_name, scan_downloads_dir,
    ActiveSession, DownloadedFileInfo, HostBootInfo, HostPlatform, NetworkInterfaceInfo,
    RunningProcess,
};
use guard_policy::{DiscoveredAccount, HardwareCurfewActions};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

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

fn admin_group_members() -> Vec<String> {
    if let Ok(admin_out) = Command::new("dscl")
        .args([".", "-read", "/Groups/admin", "GroupMembership"])
        .output()
    {
        let admin_s = String::from_utf8_lossy(&admin_out.stdout);
        if let Some(users_str) = admin_s.trim().strip_prefix("GroupMembership:") {
            return users_str
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
        }
    }
    Vec::new()
}

impl HostPlatform for NativeHostPlatform {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError> {
        let mut accounts = Vec::new();
        if let Ok(out) = Command::new("dscl")
            .args([".", "-list", "/Users", "UniqueID"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            let admins = admin_group_members();

            for line in s.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() == 2 {
                    let username = parts[0];
                    if let Ok(uid) = parts[1].parse::<u32>() {
                        if uid >= 501 {
                            let is_admin = admins.iter().any(|a| a == username);
                            accounts.push(DiscoveredAccount {
                                sid: uid.to_string(),
                                username: username.to_string(),
                                machine_id: self.machine_id.clone(),
                                is_admin,
                                group_sids: if is_admin {
                                    vec!["admin".to_string()]
                                } else {
                                    Vec::new()
                                },
                            });
                        }
                    }
                }
            }
        }
        Ok(accounts)
    }

    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError> {
        let mut sessions = Vec::new();
        if let Ok(out) = Command::new("stat")
            .args(["-f", "%Su", "/dev/console"])
            .output()
        {
            let active_user = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !active_user.is_empty() && active_user != "root" {
                if let Ok(uid_out) = Command::new("id").args(["-u", &active_user]).output() {
                    let uid_str = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();
                    let admins = admin_group_members();
                    let is_admin =
                        uid_str == "0" || admins.iter().any(|a| a == &active_user);
                    sessions.push(ActiveSession {
                        session_id: 1,
                        account: DiscoveredAccount {
                            sid: uid_str,
                            username: active_user,
                            machine_id: self.machine_id.clone(),
                            is_admin,
                            group_sids: if is_admin {
                                vec!["admin".to_string()]
                            } else {
                                Vec::new()
                            },
                        },
                        is_console_active: true,
                        is_locked: false,
                    });
                }
            }
        }
        Ok(sessions)
    }

    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError> {
        let mut processes = Vec::new();
        let mut exe_by_pid: HashMap<u32, String> = HashMap::new();
        if let Ok(out) = Command::new("ps")
            .args(["-eo", "pid=,ppid=,uid=,args="])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            for line in s.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    if let (Ok(pid), Ok(ppid), Ok(uid)) = (
                        parts[0].parse::<u32>(),
                        parts[1].parse::<u32>(),
                        parts[2].parse::<u32>(),
                    ) {
                        let exe_path = parts[3].to_string();
                        let cmdline = parts[3..].join(" ");
                        exe_by_pid.insert(pid, exe_path.clone());
                        let is_removable = exe_path.starts_with("/Volumes/");
                        processes.push(RunningProcess {
                            pid,
                            session_id: 1,
                            owner_sid: Some(uid.to_string()),
                            exe_path,
                            is_removable_drive: is_removable,
                            parent_pid: (ppid > 0).then_some(ppid),
                            parent_exe_path: None,
                            cmdline: Some(cmdline),
                        });
                    }
                }
            }
        }
        for proc_entry in &mut processes {
            if let Some(ppid) = proc_entry.parent_pid {
                proc_entry.parent_exe_path = exe_by_pid.get(&ppid).cloned();
            }
        }
        Ok(processes)
    }

    fn compute_file_sha256(&self, path: &Path) -> Result<Option<String>, AgentError> {
        compute_file_sha256_streaming(path)
    }

    fn verify_authenticode_publisher(&self, path: &Path) -> Option<String> {
        if let Ok(out) = Command::new("codesign")
            .args(["-dvv", &path.to_string_lossy()])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stderr);
            for line in s.lines() {
                if let Some(team_id) = line.strip_prefix("TeamIdentifier=") {
                    return Some(team_id.to_string());
                }
            }
        }
        None
    }

    fn request_graceful_close(&self, pid: u32) -> Result<bool, AgentError> {
        if pid == std::process::id() {
            return Err(AgentError::Platform(
                "Refusing to close self process".to_string(),
            ));
        }
        let ok = Command::new("kill")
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
        Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .map_err(AgentError::Io)?;
        Ok(())
    }

    fn lock_session(&self, _session_id: u32) -> Result<(), AgentError> {
        let _ = Command::new("CGSession").arg("-suspend").status();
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
        let _ = Command::new("dscacheutil").arg("-flushcache").status();
        let _ = Command::new("killall")
            .args(["-HUP", "mDNSResponder"])
            .status();
        Ok(())
    }

    fn set_system_dns(&self, dns_addrs: &[IpAddr]) -> Result<(), AgentError> {
        if dns_addrs.is_empty() {
            return Ok(());
        }
        let addrs: Vec<String> = dns_addrs.iter().map(|a| a.to_string()).collect();
        for service in ["Wi-Fi", "Ethernet"] {
            let mut args = vec!["-setdnsservers", service];
            let mut dns_args: Vec<&str> = addrs.iter().map(|s| s.as_str()).collect();
            args.append(&mut dns_args);
            let _ = Command::new("networksetup").args(&args).status();
        }
        self.flush_dns_cache()?;
        Ok(())
    }

    fn restore_fallback_dns(&self, fallback_addrs: &[IpAddr]) -> Result<(), AgentError> {
        self.set_system_dns(fallback_addrs)
    }

    fn list_network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, AgentError> {
        let mut out = Vec::new();
        if let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() {
            for (raw_name, data) in &networks {
                let name = raw_name.to_string_lossy().into_owned();
                if name == "lo0" {
                    continue;
                }
                let is_up = !data.ip_networks().is_empty()
                    || data.total_received() > 0
                    || data.total_transmitted() > 0;
                // Ignore macOS built-in idle system utun0/utun1 unless carrying traffic; flag active VPN tunnels.
                let is_vpn = is_vpn_or_tunnel_interface_name(&name, &name)
                    && !((name == "utun0" || name == "utun1") && data.ip_networks().is_empty());
                out.push(NetworkInterfaceInfo {
                    description: name.clone(),
                    name,
                    is_up,
                    is_vpn_or_tunnel: is_vpn,
                });
            }
        }
        Ok(out)
    }

    fn host_boot_info(&self) -> Result<HostBootInfo, AgentError> {
        let safe_mode = Command::new("sysctl")
            .args(["-n", "kern.safeboot"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() != "0" && !s.trim().is_empty());
        Ok(HostBootInfo {
            safe_mode,
            safe_mode_detail: if safe_mode {
                Some("macOS Safe Boot (kern.safeboot=1)".to_string())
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
        let dir = std::path::PathBuf::from("/Users")
            .join(clean)
            .join("Downloads");
        Ok(scan_downloads_dir(&dir, extensions))
    }
}
