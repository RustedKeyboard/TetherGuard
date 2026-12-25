use crate::error::AgentError;
use guard_policy::{DiscoveredAccount, HardwareCurfewActions, LocalDate, LocalDateTime, LocalTime};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// An interactive Windows Terminal Services (WTS) user session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSession {
    pub session_id: u32,
    pub account: DiscoveredAccount,
    pub is_console_active: bool,
    pub is_locked: bool,
}

/// Snapshot of a running OS process attributed to a session and optional user SID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub session_id: u32,
    pub owner_sid: Option<String>,
    pub exe_path: String,
    pub is_removable_drive: bool,
    pub parent_pid: Option<u32>,
    pub parent_exe_path: Option<String>,
    pub cmdline: Option<String>,
}

/// Snapshot of a host network interface used for VPN/TUN evasion detection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub description: String,
    pub is_up: bool,
    pub is_vpn_or_tunnel: bool,
}

/// Host boot/uptime metadata used for Safe Mode and unexplained agent-gap tamper detection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostBootInfo {
    pub safe_mode: bool,
    pub safe_mode_detail: Option<String>,
    pub uptime_secs: u64,
}

/// Candidate executable/installer discovered in a non-admin user's Downloads directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DownloadedFileInfo {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_epoch: u64,
}

/// Classify whether a network interface name or description represents a VPN / TUN / TAP adapter.
/// Carefully avoids false positives on standard Ethernet, Wi-Fi, loopback, and Hyper-V default switches.
pub fn is_vpn_or_tunnel_interface_name(name: &str, description: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let d = description.trim().to_ascii_lowercase();
    let combined = format!("{} {}", n, d);

    const VPN_SUBSTRINGS: &[&str] = &[
        "wintun",
        "wireguard",
        "tap-windows",
        "tap-win",
        "openvpn",
        "nordlynx",
        "nordvpn",
        "protonvpn",
        "proton vpn",
        "mullvad",
        "tailscale",
        "cloudflarewarp",
        "cloudflare warp",
        "zerotier",
        "surfshark",
        "expressvpn",
        "windscribe",
        "hotspotshield",
        "cyberghost",
        "private internet access",
        "tor-tun",
        "sing-box",
    ];
    if VPN_SUBSTRINGS.iter().any(|tok| combined.contains(tok)) {
        return true;
    }

    // Prefix match for POSIX/BSD tunnel interface names (`tun0`, `tap0`, `wg0`, `utun3`, `zt*`, `ppp0`).
    const TUN_PREFIXES: &[&str] = &["tun", "tap", "wg", "utun", "zt", "ppp"];
    for prefix in TUN_PREFIXES {
        if let Some(rest) = n.strip_prefix(prefix) {
            if rest.is_empty()
                || rest.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '_')
            {
                return true;
            }
        }
    }
    false
}

/// Non-recursively scan a user's `Downloads` directory for files matching any configured extension.
pub fn scan_downloads_dir(dir: &Path, extensions: &[String]) -> Vec<DownloadedFileInfo> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let norm_exts: Vec<String> = extensions
        .iter()
        .map(|e| {
            let trimmed = e.trim().to_ascii_lowercase();
            if trimmed.starts_with('.') {
                trimmed
            } else {
                format!(".{}", trimmed)
            }
        })
        .filter(|e| e.len() > 1)
        .collect();
    if norm_exts.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower_name = fname.to_ascii_lowercase();
        if !norm_exts.iter().any(|ext| lower_name.ends_with(ext)) {
            continue;
        }
        let modified_epoch = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        out.push(DownloadedFileInfo {
            path: path.to_string_lossy().into_owned(),
            file_name: fname.to_string(),
            size_bytes: meta.len(),
            modified_epoch,
        });
    }
    out
}

/// Platform-neutral OS abstraction so all enforcement & DNS failsafe logic is unit-testable
/// on both Windows and Linux while real Win32 calls live strictly in `#[cfg(windows)] win_platform.rs`.
pub trait HostPlatform: Send + Sync {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError>;
    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError>;
    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError>;
    fn compute_file_sha256(&self, path: &Path) -> Result<Option<String>, AgentError>;
    fn verify_authenticode_publisher(&self, path: &Path) -> Option<String>;
    fn file_size_bytes(&self, path: &Path) -> Option<u64> {
        std::fs::metadata(path).ok().map(|m| m.len())
    }
    fn list_network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, AgentError> {
        Ok(Vec::new())
    }
    fn host_boot_info(&self) -> Result<HostBootInfo, AgentError> {
        Ok(HostBootInfo::default())
    }
    fn list_user_downloads(
        &self,
        _user_sid: &str,
        _username: &str,
        _extensions: &[String],
    ) -> Result<Vec<DownloadedFileInfo>, AgentError> {
        Ok(Vec::new())
    }
    fn request_graceful_close(&self, pid: u32) -> Result<bool, AgentError>;
    fn terminate_process(&self, pid: u32) -> Result<(), AgentError>;
    fn lock_session(&self, session_id: u32) -> Result<(), AgentError>;
    fn apply_hardware_curfew(
        &self,
        session_id: u32,
        actions: HardwareCurfewActions,
    ) -> Result<(), AgentError>;
    fn flush_dns_cache(&self) -> Result<(), AgentError>;
    fn set_system_dns(&self, dns_addrs: &[IpAddr]) -> Result<(), AgentError>;
    fn restore_fallback_dns(&self, fallback_addrs: &[IpAddr]) -> Result<(), AgentError>;
}

/// Mutable state recorded by `MockHostPlatform` for deterministic cross-platform tests.
#[derive(Clone, Debug, Default)]
pub struct MockHostState {
    pub local_accounts: Vec<DiscoveredAccount>,
    pub active_sessions: Vec<ActiveSession>,
    pub processes: Vec<RunningProcess>,
    pub file_hashes: HashMap<String, String>,
    pub verified_publishers: HashMap<String, String>,
    pub file_sizes: HashMap<String, u64>,
    pub network_interfaces: Vec<NetworkInterfaceInfo>,
    pub boot_info: HostBootInfo,
    pub user_downloads: HashMap<String, Vec<DownloadedFileInfo>>,
    pub graceful_closed_pids: Vec<u32>,
    pub terminated_pids: Vec<u32>,
    pub locked_sessions: Vec<u32>,
    pub hardware_actions: Vec<(u32, HardwareCurfewActions)>,
    pub dns_cache_flushes: usize,
    pub configured_dns_history: Vec<Vec<IpAddr>>,
    pub restored_dns_history: Vec<Vec<IpAddr>>,
}

/// Deterministic in-memory `HostPlatform` implementation for testing on Windows & Linux.
#[derive(Clone, Debug, Default)]
pub struct MockHostPlatform {
    pub state: Arc<Mutex<MockHostState>>,
}

impl MockHostPlatform {
    pub fn new() -> Self {
        Self::default()
    }
}

impl HostPlatform for MockHostPlatform {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError> {
        Ok(self
            .state
            .lock()
            .expect("mock state lock")
            .local_accounts
            .clone())
    }

    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError> {
        Ok(self
            .state
            .lock()
            .expect("mock state lock")
            .active_sessions
            .clone())
    }

    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError> {
        Ok(self.state.lock().expect("mock state lock").processes.clone())
    }

    fn compute_file_sha256(&self, path: &Path) -> Result<Option<String>, AgentError> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        let guard = self.state.lock().expect("mock state lock");
        Ok(guard
            .file_hashes
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == key)
            .map(|(_, v)| v.clone()))
    }

    fn verify_authenticode_publisher(&self, path: &Path) -> Option<String> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        let guard = self.state.lock().expect("mock state lock");
        guard
            .verified_publishers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == key)
            .map(|(_, v)| v.clone())
    }

    fn file_size_bytes(&self, path: &Path) -> Option<u64> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        let guard = self.state.lock().expect("mock state lock");
        guard
            .file_sizes
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == key)
            .map(|(_, v)| *v)
    }

    fn list_network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, AgentError> {
        Ok(self
            .state
            .lock()
            .expect("mock state lock")
            .network_interfaces
            .clone())
    }

    fn host_boot_info(&self) -> Result<HostBootInfo, AgentError> {
        Ok(self.state.lock().expect("mock state lock").boot_info.clone())
    }

    fn list_user_downloads(
        &self,
        user_sid: &str,
        username: &str,
        extensions: &[String],
    ) -> Result<Vec<DownloadedFileInfo>, AgentError> {
        let guard = self.state.lock().expect("mock state lock");
        let files = guard
            .user_downloads
            .get(user_sid)
            .or_else(|| guard.user_downloads.get(username))
            .cloned()
            .unwrap_or_default();
        if extensions.is_empty() {
            return Ok(files);
        }
        let norm_exts: Vec<String> = extensions
            .iter()
            .map(|e| {
                let t = e.trim().to_ascii_lowercase();
                if t.starts_with('.') {
                    t
                } else {
                    format!(".{}", t)
                }
            })
            .collect();
        Ok(files
            .into_iter()
            .filter(|f| {
                let lower = f.file_name.to_ascii_lowercase();
                norm_exts.iter().any(|ext| lower.ends_with(ext))
            })
            .collect())
    }

    fn request_graceful_close(&self, pid: u32) -> Result<bool, AgentError> {
        let mut guard = self.state.lock().expect("mock state lock");
        guard.graceful_closed_pids.push(pid);
        Ok(true)
    }

    fn terminate_process(&self, pid: u32) -> Result<(), AgentError> {
        let mut guard = self.state.lock().expect("mock state lock");
        guard.terminated_pids.push(pid);
        guard.processes.retain(|p| p.pid != pid);
        Ok(())
    }

    fn lock_session(&self, session_id: u32) -> Result<(), AgentError> {
        let mut guard = self.state.lock().expect("mock state lock");
        guard.locked_sessions.push(session_id);
        for sess in &mut guard.active_sessions {
            if sess.session_id == session_id {
                sess.is_locked = true;
            }
        }
        Ok(())
    }

    fn apply_hardware_curfew(
        &self,
        session_id: u32,
        actions: HardwareCurfewActions,
    ) -> Result<(), AgentError> {
        self.state
            .lock()
            .expect("mock state lock")
            .hardware_actions
            .push((session_id, actions));
        Ok(())
    }

    fn flush_dns_cache(&self) -> Result<(), AgentError> {
        self.state.lock().expect("mock state lock").dns_cache_flushes += 1;
        Ok(())
    }

    fn set_system_dns(&self, dns_addrs: &[IpAddr]) -> Result<(), AgentError> {
        self.state
            .lock()
            .expect("mock state lock")
            .configured_dns_history
            .push(dns_addrs.to_vec());
        Ok(())
    }

    fn restore_fallback_dns(&self, fallback_addrs: &[IpAddr]) -> Result<(), AgentError> {
        self.state
            .lock()
            .expect("mock state lock")
            .restored_dns_history
            .push(fallback_addrs.to_vec());
        Ok(())
    }
}


/// Stream a file through SHA-256 (`ring::digest`) without buffering the entire executable in RAM.
pub fn compute_file_sha256_streaming(path: &Path) -> Result<Option<String>, AgentError> {
    use std::io::Read;
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AgentError::Io(e)),
    };
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    Ok(Some(hex::encode(digest.as_ref())))
}

/// Return the host's current local wall-clock date & time (`LocalDateTime`).
/// On Windows, uses `GetLocalTime` directly for exact OS timezone & DST handling.
pub fn current_local_datetime() -> LocalDateTime {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe {
            GetLocalTime(&mut st);
        }
        if let (Ok(date), Ok(t)) = (
            LocalDate::new(st.wYear as i32, st.wMonth as u8, st.wDay as u8),
            LocalTime::new(st.wHour as u8, st.wMinute as u8),
        ) {
            return LocalDateTime::new(date, t);
        }
    }

    let now = time::OffsetDateTime::now_utc();
    let date = LocalDate::new(now.year(), now.month() as u8, now.day())
        .expect("valid OffsetDateTime date");
    let t = LocalTime::new(now.hour(), now.minute()).expect("valid OffsetDateTime time");
    LocalDateTime::new(date, t)
}

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
