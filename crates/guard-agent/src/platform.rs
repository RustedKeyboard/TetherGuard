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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub session_id: u32,
    pub owner_sid: Option<String>,
    pub exe_path: String,
    pub is_removable_drive: bool,
}

/// Platform-neutral OS abstraction so all enforcement & DNS failsafe logic is unit-testable
/// on both Windows and Linux while real Win32 calls live strictly in `#[cfg(windows)] win_platform.rs`.
pub trait HostPlatform: Send + Sync {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError>;
    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError>;
    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError>;
    fn compute_file_sha256(&self, path: &Path) -> Result<Option<String>, AgentError>;
    fn verify_authenticode_publisher(&self, path: &Path) -> Option<String>;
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

/// Non-Windows fallback `HostPlatform` using `sysinfo` for cross-platform compilation and local dev.
#[cfg(not(windows))]
#[derive(Clone, Debug)]
pub struct NativeHostPlatform {
    machine_id: String,
}

#[cfg(not(windows))]
impl NativeHostPlatform {
    pub fn new(machine_id: impl Into<String>) -> Self {
        Self {
            machine_id: machine_id.into(),
        }
    }
}

#[cfg(not(windows))]
impl HostPlatform for NativeHostPlatform {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError> {
        let _ = &self.machine_id;
        Ok(Vec::new())
    }

    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError> {
        Ok(Vec::new())
    }

    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError> {
        let mut sys = sysinfo::System::new().map_err(|e| AgentError::Platform(e.to_string()))?;
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut out = Vec::new();
        for (pid, proc_info) in sys.processes() {
            if let Some(exe) = proc_info.exe() {
                out.push(RunningProcess {
                    pid: pid.as_u32(),
                    session_id: 0,
                    owner_sid: None,
                    exe_path: exe.to_string_lossy().into_owned(),
                    is_removable_drive: false,
                });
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
        Ok(())
    }

    fn set_system_dns(&self, _dns_addrs: &[IpAddr]) -> Result<(), AgentError> {
        Ok(())
    }

    fn restore_fallback_dns(&self, _fallback_addrs: &[IpAddr]) -> Result<(), AgentError> {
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
