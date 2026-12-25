//! Cross-platform Windows Service Control Manager (SCM) specification, trait abstraction,
//! and native `#[cfg(windows)]` LocalSystem service lifecycle runner.
//!
//! All Win32 FFI calls are strictly isolated behind `#[cfg(windows)]` so workspace builds
//! and tests succeed on both Windows and Linux.

use std::path::PathBuf;

/// Exit code returned by `--service-worker` when it has swapped the binary on disk
/// and wants Windows SCM to restart the service with the newly installed executable.
pub const SERVICE_WORKER_UPDATED_EXIT_CODE: u32 = 42;

/// Exit code returned by `--service-worker` when the server revoked the client key.
pub const SERVICE_WORKER_REVOKED_EXIT_CODE: u32 = 2;

/// Sanitize an identifier (such as a client key ID) for safe use in Windows service names
/// and `ProgramData` directory segments.
pub fn sanitize_service_id(raw: &str) -> String {
    let trimmed = raw.strip_prefix("key_").unwrap_or(raw);
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}

/// Platform-neutral specification describing a managed Windows Service installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub service_name: String,
    pub display_name: String,
    pub description: String,
    pub program_data_subdir: String,
    pub install_rel_path: PathBuf,
    pub migrate_key_id: Option<String>,
    pub strip_stamped_trailer: bool,
    pub extra_args: Vec<String>,
    pub start_on_install: bool,
}

impl ServiceSpec {
    /// Build a custom `ServiceSpec` (e.g., for `guard-agent` under `C:\Program Files\TetherGuard`).
    pub fn new(
        service_name: impl Into<String>,
        display_name: impl Into<String>,
        description: impl Into<String>,
        program_data_subdir: impl Into<String>,
        install_rel_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            display_name: display_name.into(),
            description: description.into(),
            program_data_subdir: program_data_subdir.into(),
            install_rel_path: install_rel_path.into(),
            migrate_key_id: None,
            strip_stamped_trailer: false,
            extra_args: Vec::new(),
            start_on_install: true,
        }
    }

    /// Strip any `TTHCFG01` stamped configuration trailer when copying the service binary to disk.
    pub fn with_strip_stamped_trailer(mut self, strip: bool) -> Self {
        self.strip_stamped_trailer = strip;
        self
    }

    /// Append extra CLI arguments to the Windows SCM `binPath=` command line after `--service <name>`.
    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = args;
        self
    }

    /// Control whether `install_windows_service_spec` immediately runs `sc.exe start`.
    /// Set to `false` when installing from an already-running process holding the same ports.
    pub fn with_start_on_install(mut self, start: bool) -> Self {
        self.start_on_install = start;
        self
    }

    /// Format the full Windows SCM `binPath=` string (`"<exe>" --service <name> [extra_args...]`).
    pub fn build_bin_path(&self) -> String {
        let target = self.install_target_path();
        let mut parts = vec![
            format!("\"{}\"", target.display()),
            "--service".to_string(),
            self.service_name.clone(),
        ];
        for arg in &self.extra_args {
            if arg.contains(' ') || arg.contains('\t') {
                parts.push(format!("\"{}\"", arg.replace('"', "\\\"")));
            } else {
                parts.push(arg.clone());
            }
        }
        parts.join(" ")
    }

    /// Canonical `ServiceSpec` for a Tether desktop/server agent key ID.
    pub fn tether_agent(client_key_id: &str, device_name: &str) -> Self {
        let short = sanitize_service_id(client_key_id);
        let svc_name = format!("TetherAgent-{}", short);
        let clean_device: String = device_name
            .chars()
            .filter(|c| !matches!(c, '"' | '\r' | '\n'))
            .take(64)
            .collect();
        let display_name = if clean_device.is_empty() {
            format!("Tether Remote Agent ({})", short)
        } else {
            format!("Tether Remote Agent ({})", clean_device)
        };
        let description = format!(
            "Tether zero-trust remote management agent ({} / {}). Provides unattended remote access across boot, logon screen, and all users.",
            clean_device, client_key_id
        );
        Self {
            service_name: svc_name,
            display_name,
            description,
            program_data_subdir: "Tether".to_string(),
            install_rel_path: PathBuf::from("agents").join(&short).join("tether-agent.exe"),
            migrate_key_id: Some(client_key_id.to_string()),
            strip_stamped_trailer: false,
            extra_args: Vec::new(),
            start_on_install: true,
        }
    }

    /// Resolve the system data base directory (e.g., `C:\ProgramData\<program_data_subdir>`).
    pub fn system_data_base_dir(&self) -> PathBuf {
        let base = std::env::var("ProgramData")
            .or_else(|_| std::env::var("ALLUSERSPROFILE"))
            .unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join(&self.program_data_subdir)
    }

    /// Resolve the full installed binary path for this service.
    pub fn install_target_path(&self) -> PathBuf {
        self.system_data_base_dir().join(&self.install_rel_path)
    }
}

/// Returns true if `std::env::current_exe()` matches `target` (after canonicalization when possible).
pub fn is_running_from_path(target: &std::path::Path) -> bool {
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    match (std::fs::canonicalize(&current), std::fs::canonicalize(target)) {
        (Ok(a), Ok(b)) => a == b,
        _ => {
            #[cfg(windows)]
            {
                current
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&target.to_string_lossy())
            }
            #[cfg(not(windows))]
            {
                current == target
            }
        }
    }
}

/// Control events delivered by the OS Service Control Manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceControlEvent {
    Stop,
    Shutdown,
    SessionChange,
}

/// Platform-neutral trait abstracting OS service privilege & installation queries so
/// higher-level crates remain unit-testable on both Windows and Linux.
pub trait ServiceRunner: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn is_running_as_system(&self) -> bool;
    fn is_installed(&self, service_name: &str) -> bool;
}

/// Default platform-backed `ServiceRunner` implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeServiceRunner;

impl ServiceRunner for NativeServiceRunner {
    fn is_elevated(&self) -> bool {
        #[cfg(windows)]
        {
            windows_impl::is_elevated()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn is_running_as_system(&self) -> bool {
        #[cfg(windows)]
        {
            windows_impl::is_running_as_system()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn is_installed(&self, service_name: &str) -> bool {
        #[cfg(windows)]
        {
            windows_impl::is_service_installed_by_name(service_name)
        }
        #[cfg(not(windows))]
        {
            let _ = service_name;
            false
        }
    }
}

#[cfg(windows)]
pub mod windows_impl {
    use super::{
        sanitize_service_id, ServiceSpec, SERVICE_WORKER_REVOKED_EXIT_CODE,
        SERVICE_WORKER_UPDATED_EXIT_CODE,
    };
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_SERVICE_SPECIFIC_ERROR, HANDLE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, GetTokenInformation, IsWellKnownSid, SecurityIdentification,
        SetTokenInformation, TokenElevation, TokenPrimary, TokenSessionId, TokenUser,
        WinLocalSystemSid, TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_ACCEPT_SESSIONCHANGE,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
        TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
        PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };

    const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;
    const STILL_ACTIVE_CODE: u32 = 259;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

    static SERVICE_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static SESSION_CHANGE_SIGNALED: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE_RAW: AtomicUsize = AtomicUsize::new(0);
    static ACTIVE_SERVICE_NAME: Mutex<Option<String>> = Mutex::new(None);
    static ACTIVE_SERVICE_KEY_ID: Mutex<Option<String>> = Mutex::new(None);
    static ACTIVE_SERVICE_SPEC: Mutex<Option<ServiceSpec>> = Mutex::new(None);
    static IN_PROCESS_RUNNER: Mutex<Option<Box<dyn FnOnce(Arc<AtomicBool>) -> u32 + Send>>> =
        Mutex::new(None);

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn service_name(client_key_id: &str) -> String {
        format!("TetherAgent-{}", sanitize_service_id(client_key_id))
    }

    pub fn system_data_base_dir() -> PathBuf {
        let base = std::env::var("ProgramData")
            .or_else(|_| std::env::var("ALLUSERSPROFILE"))
            .unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("Tether")
    }

    pub fn system_install_target_path(client_key_id: &str) -> PathBuf {
        system_data_base_dir()
            .join("agents")
            .join(sanitize_service_id(client_key_id))
            .join("tether-agent.exe")
    }

    /// Returns true if the current process has an elevated Administrator or SYSTEM token.
    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut TOKEN_ELEVATION as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    /// Returns true if the current process is running under `NT AUTHORITY\SYSTEM`.
    pub fn is_running_as_system() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return false;
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut _,
                needed,
                &mut needed,
            );
            let is_sys = if ok != 0 {
                let user = &*(buf.as_ptr() as *const TOKEN_USER);
                !user.User.Sid.is_null() && IsWellKnownSid(user.User.Sid, WinLocalSystemSid) != 0
            } else {
                false
            };
            CloseHandle(token);
            is_sys
        }
    }

    /// Returns true if the current executable lives inside `ProgramData\<program_data_subdir>`.
    pub fn is_running_from_program_data_dir(subdir: &str) -> bool {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => return false,
        };
        let base = std::env::var("ProgramData")
            .or_else(|_| std::env::var("ALLUSERSPROFILE"))
            .unwrap_or_else(|_| r"C:\ProgramData".to_string());
        let sys_dir = PathBuf::from(base)
            .join(subdir)
            .to_string_lossy()
            .to_ascii_lowercase();
        exe.to_string_lossy()
            .to_ascii_lowercase()
            .starts_with(&sys_dir)
    }

    /// Returns true if the current executable lives inside `ProgramData\Tether`.
    pub fn is_running_from_program_data() -> bool {
        is_running_from_program_data_dir("Tether")
    }

    /// Returns true if the named Windows Service exists and is NOT disabled or marked for deletion.
    /// Uses native Win32 SCM APIs (zero subprocess overhead).
    pub fn is_service_installed_by_name(svc_name: &str) -> bool {
        let svc_w = to_wide_null(svc_name);
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return false;
            }
            let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_CONFIG);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return false;
            }
            let mut needed: u32 = 0;
            QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
            let active = if needed > 0 && needed <= 65536 {
                let mut buf = vec![0u8; needed as usize];
                if QueryServiceConfigW(
                    svc,
                    buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
                    needed,
                    &mut needed,
                ) != 0
                {
                    let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                    cfg.dwStartType != SERVICE_DISABLED
                } else {
                    false
                }
            } else {
                false
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            active
        }
    }

    pub fn is_service_installed(client_key_id: &str) -> bool {
        is_service_installed_by_name(&service_name(client_key_id))
    }

    /// Triggers a Windows UAC elevation prompt to run `<current_exe> --install` as Administrator.
    pub fn prompt_uac_install_service() -> Result<bool, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate current executable: {}", e))?;
        let verb_w = to_wide_null("runas");
        let file_w = to_wide_null(&exe.to_string_lossy());
        let params_w = to_wide_null("--install");

        unsafe {
            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.nShow = 0; // SW_HIDE

            if ShellExecuteExW(&mut sei) == 0 {
                let err = GetLastError();
                if err == ERROR_CANCELLED {
                    return Ok(false);
                }
                return Err(format!("UAC elevation request failed (Win32 error {})", err));
            }

            if sei.hProcess.is_null() {
                return Ok(false);
            }

            let wait = WaitForSingleObject(sei.hProcess, 60_000);
            let mut exit_code: u32 = 1;
            let got_exit = GetExitCodeProcess(sei.hProcess, &mut exit_code) != 0;
            CloseHandle(sei.hProcess);

            Ok(wait == WAIT_OBJECT_0 && got_exit && exit_code == 0)
        }
    }

    fn migrate_user_state_to_program_data(spec: &ServiceSpec, client_key_id: &str) {
        let user_base = match std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("APPDATA"))
            .ok()
        {
            Some(b) => PathBuf::from(b).join(&spec.program_data_subdir),
            None => return,
        };
        let sys_base = spec.system_data_base_dir();
        let _ = std::fs::create_dir_all(&sys_base);

        let user_mid = user_base.join("machine_id");
        let sys_mid = sys_base.join("machine_id");
        if user_mid.exists() && !sys_mid.exists() {
            let _ = std::fs::copy(&user_mid, &sys_mid);
        }

        let short = sanitize_service_id(client_key_id);
        let user_ident = user_base.join("identities").join(format!("{}.json", short));
        let sys_ident_dir = sys_base.join("identities");
        let sys_ident = sys_ident_dir.join(format!("{}.json", short));
        if user_ident.exists() && !sys_ident.exists() {
            let _ = std::fs::create_dir_all(&sys_ident_dir);
            let _ = std::fs::copy(&user_ident, &sys_ident);
        }
    }

    fn stop_service_and_wait(svc_name: &str, timeout: Duration) {
        let _ = Command::new("sc.exe")
            .args(["stop", svc_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let out = Command::new("sc.exe")
                .args(["query", svc_name])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(o) if !o.status.success() => return,
                Ok(o) => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    if text.contains("STOPPED") {
                        return;
                    }
                }
                Err(_) => return,
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn copy_self_to_system_path(target: &Path, strip_trailer: bool) -> Result<(), String> {
        let current = std::env::current_exe()
            .map_err(|e| format!("Failed to determine current executable path: {}", e))?;
        let same_file = match (std::fs::canonicalize(&current), std::fs::canonicalize(target)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if same_file && !strip_trailer {
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create '{}': {}", parent.display(), e))?;
        }
        let tmp = target.with_extension("install.tmp");
        if strip_trailer {
            let raw = std::fs::read(&current)
                .map_err(|e| format!("Failed to read current executable '{}': {}", current.display(), e))?;
            let clean = crate::signing::strip_existing_trailer(&raw);
            if same_file && clean.len() == raw.len() {
                return Ok(());
            }
            std::fs::write(&tmp, clean)
                .map_err(|e| format!("Failed to write stripped agent to '{}': {}", tmp.display(), e))?;
        } else {
            std::fs::copy(&current, &tmp)
                .map_err(|e| format!("Failed to copy agent to '{}': {}", tmp.display(), e))?;
        }
        if let Err(e) = std::fs::rename(&tmp, target) {
            let old = target.with_extension("exe.old");
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(target, &old);
            if let Err(e2) = std::fs::rename(&tmp, target) {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!(
                    "Failed to finalize installed service binary '{}' ({} / {})",
                    target.display(),
                    e,
                    e2
                ));
            }
        }
        Ok(())
    }

    /// Install (or update) and start a native Windows Service running as `LocalSystem`
    /// with auto-start at boot and crash recovery using a `ServiceSpec`.
    pub fn install_windows_service_spec(spec: &ServiceSpec) -> Result<String, String> {
        let svc_name = &spec.service_name;
        let target = spec.install_target_path();

        if let Some(ref key_id) = spec.migrate_key_id {
            migrate_user_state_to_program_data(spec, key_id);
        }

        let exists = Command::new("sc.exe")
            .args(["query", svc_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            stop_service_and_wait(svc_name, Duration::from_secs(6));
        }

        copy_self_to_system_path(&target, spec.strip_stamped_trailer)?;

        let bin_path = spec.build_bin_path();
        let sc_out = if exists {
            Command::new("sc.exe")
                .args([
                    "config",
                    svc_name,
                    "binPath=",
                    &bin_path,
                    "start=",
                    "auto",
                    "DisplayName=",
                    &spec.display_name,
                    "obj=",
                    "LocalSystem",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to execute sc.exe config: {}", e))?
        } else {
            Command::new("sc.exe")
                .args([
                    "create",
                    svc_name,
                    "binPath=",
                    &bin_path,
                    "start=",
                    "auto",
                    "DisplayName=",
                    &spec.display_name,
                    "obj=",
                    "LocalSystem",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to execute sc.exe create: {}", e))?
        };

        if !sc_out.status.success() {
            let stderr = String::from_utf8_lossy(&sc_out.stderr);
            let stdout = String::from_utf8_lossy(&sc_out.stdout);
            return Err(format!(
                "sc.exe {} failed: {} {}",
                if exists { "config" } else { "create" },
                stderr.trim(),
                stdout.trim()
            ));
        }

        let _ = Command::new("sc.exe")
            .args(["description", svc_name, &spec.description])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        let _ = Command::new("sc.exe")
            .args([
                "failure",
                svc_name,
                "reset=",
                "86400",
                "actions=",
                "restart/3000/restart/5000/restart/10000",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("sc.exe")
            .args(["failureflag", svc_name, "1"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        if spec.start_on_install {
            let start_out = Command::new("sc.exe")
                .args(["start", svc_name])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to execute sc.exe start: {}", e))?;

            if !start_out.status.success() {
                let stdout = String::from_utf8_lossy(&start_out.stdout);
                let stderr = String::from_utf8_lossy(&start_out.stderr);
                if !stdout.contains("1056") && !stderr.contains("1056") {
                    return Err(format!(
                        "Service '{}' was created but failed to start: {} {}",
                        svc_name,
                        stderr.trim(),
                        stdout.trim()
                    ));
                }
            }

            Ok(format!(
                "Installed and started Windows Service '{}' ({})",
                svc_name,
                target.display()
            ))
        } else {
            Ok(format!(
                "Installed Windows Service '{}' ({}) with automatic startup at boot",
                svc_name,
                target.display()
            ))
        }
    }

    /// Install (or update) and start the standard Tether Agent Windows Service.
    pub fn install_windows_service(client_key_id: &str, device_name: &str) -> Result<String, String> {
        let spec = ServiceSpec::tether_agent(client_key_id, device_name);
        install_windows_service_spec(&spec)
    }

    /// Remove a Windows Service registration and optionally stop/delete its installed binary.
    pub fn uninstall_windows_service_at(svc_name: &str, target_binary: &Path, stop_now: bool) {
        let _ = Command::new("sc.exe")
            .args(["config", svc_name, "start=", "disabled"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if stop_now {
            stop_service_and_wait(svc_name, Duration::from_secs(5));
        }
        let _ = Command::new("sc.exe")
            .args(["delete", svc_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        if stop_now {
            let current = std::env::current_exe().ok();
            let is_self = match (
                current.and_then(|c| std::fs::canonicalize(c).ok()),
                std::fs::canonicalize(target_binary).ok(),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if !is_self {
                let _ = std::fs::remove_file(target_binary);
            }
        }
    }

    pub fn uninstall_windows_service(svc_name: &str, client_key_id: &str, stop_now: bool) {
        let target = system_install_target_path(client_key_id);
        uninstall_windows_service_at(svc_name, &target, stop_now);
    }

    // ============================================================================
    // Native Windows Service Control Manager (SCM) Supervisor (`--service`)
    // ============================================================================

    fn set_scm_status(state: u32, controls: u32, win32_exit: u32, svc_exit: u32, wait_hint: u32) {
        let raw = STATUS_HANDLE_RAW.load(Ordering::SeqCst);
        if raw == 0 {
            return;
        }
        let handle = raw as SERVICE_STATUS_HANDLE;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: win32_exit,
            dwServiceSpecificExitCode: svc_exit,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                SERVICE_STOP_REQUESTED.store(true, Ordering::SeqCst);
                set_scm_status(SERVICE_STOP_PENDING, 0, 0, 0, 5000);
                0
            }
            SERVICE_CONTROL_SESSIONCHANGE => {
                SESSION_CHANGE_SIGNALED.store(true, Ordering::SeqCst);
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    struct SpawnedWorker {
        process_handle: HANDLE,
        session_id: u32,
    }

    impl SpawnedWorker {
        fn poll_exit_code(&self) -> Option<u32> {
            unsafe {
                let mut code: u32 = 0;
                if GetExitCodeProcess(self.process_handle, &mut code) != 0
                    && code != STILL_ACTIVE_CODE
                {
                    Some(code)
                } else {
                    None
                }
            }
        }

        fn terminate_and_close(self) {
            unsafe {
                TerminateProcess(self.process_handle, 0);
                WaitForSingleObject(self.process_handle, 3000);
                CloseHandle(self.process_handle);
            }
        }

        fn close(self) {
            unsafe {
                CloseHandle(self.process_handle);
            }
        }
    }

    fn spawn_worker_in_session(
        exe_path: &Path,
        svc_name: &str,
        target_session_id: u32,
    ) -> Result<SpawnedWorker, String> {
        let cmd_line = format!("\"{}\" --service-worker {}", exe_path.display(), svc_name);
        let mut cmd_w = to_wide_null(&cmd_line);
        let mut desktop_w = to_wide_null(r"winsta0\default");

        unsafe {
            let mut self_token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut self_token) == 0 {
                return Err(format!("OpenProcessToken failed: {}", GetLastError()));
            }

            let mut dup_token: HANDLE = null_mut();
            let dup_ok = DuplicateTokenEx(
                self_token,
                MAXIMUM_ALLOWED,
                null(),
                SecurityIdentification,
                TokenPrimary,
                &mut dup_token,
            );
            CloseHandle(self_token);
            if dup_ok == 0 {
                return Err(format!("DuplicateTokenEx failed: {}", GetLastError()));
            }

            let sid = target_session_id;
            let set_ok = SetTokenInformation(
                dup_token,
                TokenSessionId,
                &sid as *const u32 as *const _,
                std::mem::size_of::<u32>() as u32,
            );
            if set_ok == 0 {
                let err = GetLastError();
                CloseHandle(dup_token);
                return Err(format!(
                    "SetTokenInformation(TokenSessionId={}) failed: {}",
                    sid, err
                ));
            }

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop_w.as_mut_ptr();

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let create_ok = CreateProcessAsUserW(
                dup_token,
                null(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                null(),
                null(),
                &si,
                &mut pi,
            );
            let err = GetLastError();
            CloseHandle(dup_token);

            if create_ok == 0 {
                return Err(format!(
                    "CreateProcessAsUserW(session={}) failed: {}",
                    sid, err
                ));
            }
            CloseHandle(pi.hThread);
            Ok(SpawnedWorker {
                process_handle: pi.hProcess,
                session_id: sid,
            })
        }
    }

    fn spawn_worker_session0(exe_path: &Path, svc_name: &str) -> Result<SpawnedWorker, String> {
        use std::os::windows::io::IntoRawHandle;
        let child = Command::new(exe_path)
            .args(["--service-worker", svc_name])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to spawn Session 0 worker: {}", e))?;
        Ok(SpawnedWorker {
            process_handle: child.into_raw_handle() as HANDLE,
            session_id: INVALID_SESSION_ID,
        })
    }

    unsafe extern "system" fn service_main_supervisor(_argc: u32, _argv: *mut *mut u16) {
        let svc_name = ACTIVE_SERVICE_NAME
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "TetherAgent".to_string());
        let key_id = ACTIVE_SERVICE_KEY_ID
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default();
        let active_spec = ACTIVE_SERVICE_SPEC.lock().ok().and_then(|g| g.clone());

        let svc_w = to_wide_null(&svc_name);
        let handle = RegisterServiceCtrlHandlerExW(
            svc_w.as_ptr(),
            Some(service_control_handler),
            null_mut(),
        );
        if handle.is_null() {
            return;
        }
        STATUS_HANDLE_RAW.store(handle as usize, Ordering::SeqCst);
        set_scm_status(SERVICE_START_PENDING, 0, 0, 0, 5000);

        if let Ok(exe) = std::env::current_exe() {
            let old = exe.with_extension("exe.old");
            let _ = std::fs::remove_file(old);
        }

        let accepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
        set_scm_status(SERVICE_RUNNING, accepted, 0, 0, 0);

        let exe_path = match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => {
                set_scm_status(SERVICE_STOPPED, 0, 1, 0, 0);
                return;
            }
        };

        let mut worker: Option<SpawnedWorker> = None;
        let mut exit_win32: u32 = 0;
        let mut exit_specific: u32 = 0;

        while !SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
            let active_sid = WTSGetActiveConsoleSessionId();

            if let Some(ref w) = worker {
                if let Some(code) = w.poll_exit_code() {
                    let finished = worker.take().unwrap();
                    finished.close();

                    if code == SERVICE_WORKER_REVOKED_EXIT_CODE {
                        if let Some(ref spec) = active_spec {
                            uninstall_windows_service_at(
                                &svc_name,
                                &spec.install_target_path(),
                                false,
                            );
                        } else {
                            uninstall_windows_service(&svc_name, &key_id, false);
                        }
                        break;
                    }
                    if code == SERVICE_WORKER_UPDATED_EXIT_CODE {
                        exit_win32 = ERROR_SERVICE_SPECIFIC_ERROR;
                        exit_specific = SERVICE_WORKER_UPDATED_EXIT_CODE;
                        break;
                    }
                    for _ in 0..4 {
                        if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                } else if active_sid != INVALID_SESSION_ID && w.session_id != active_sid {
                    let old = worker.take().unwrap();
                    old.terminate_and_close();
                }
            }

            if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
                break;
            }

            if worker.is_none() {
                let spawned = if active_sid != INVALID_SESSION_ID {
                    spawn_worker_in_session(&exe_path, &svc_name, active_sid)
                        .or_else(|_| spawn_worker_session0(&exe_path, &svc_name))
                } else {
                    spawn_worker_session0(&exe_path, &svc_name)
                };
                if let Ok(w) = spawned {
                    worker = Some(w);
                }
            }

            SESSION_CHANGE_SIGNALED.store(false, Ordering::SeqCst);
            for _ in 0..4 {
                if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst)
                    || SESSION_CHANGE_SIGNALED.load(Ordering::SeqCst)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }

        if let Some(w) = worker.take() {
            w.terminate_and_close();
        }

        set_scm_status(SERVICE_STOPPED, 0, exit_win32, exit_specific, 0);
    }

    unsafe extern "system" fn service_main_in_process(_argc: u32, _argv: *mut *mut u16) {
        let svc_name = ACTIVE_SERVICE_NAME
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "TetherGuardAgent".to_string());

        let svc_w = to_wide_null(&svc_name);
        let handle = RegisterServiceCtrlHandlerExW(
            svc_w.as_ptr(),
            Some(service_control_handler),
            null_mut(),
        );
        if handle.is_null() {
            return;
        }
        STATUS_HANDLE_RAW.store(handle as usize, Ordering::SeqCst);
        SERVICE_STOP_REQUESTED.store(false, Ordering::SeqCst);
        set_scm_status(SERVICE_START_PENDING, 0, 0, 0, 5000);

        let accepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
        set_scm_status(SERVICE_RUNNING, accepted, 0, 0, 0);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let watcher_stop = Arc::clone(&stop_flag);
        let watcher_done = Arc::new(AtomicBool::new(false));
        let watcher_done_flag = Arc::clone(&watcher_done);
        let watcher = std::thread::spawn(move || {
            while !watcher_done_flag.load(Ordering::SeqCst) {
                if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
                    watcher_stop.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });

        let runner = IN_PROCESS_RUNNER.lock().ok().and_then(|mut g| g.take());
        let exit_code = match runner {
            Some(f) => f(stop_flag),
            None => 0,
        };
        watcher_done.store(true, Ordering::SeqCst);
        let _ = watcher.join();

        let (win32_exit, svc_exit) = if exit_code == 0 {
            (0, 0)
        } else {
            (ERROR_SERVICE_SPECIFIC_ERROR, exit_code)
        };
        set_scm_status(SERVICE_STOPPED, 0, win32_exit, svc_exit, 0);
    }

    /// Entry point for `--service [service_name]` running the session-0 worker supervisor.
    pub fn run_windows_service(
        client_key_id: &str,
        explicit_service_name: Option<String>,
    ) -> Result<(), String> {
        let svc_name = explicit_service_name.unwrap_or_else(|| service_name(client_key_id));
        if let Ok(mut g) = ACTIVE_SERVICE_NAME.lock() {
            *g = Some(svc_name.clone());
        }
        if let Ok(mut g) = ACTIVE_SERVICE_KEY_ID.lock() {
            *g = Some(client_key_id.to_string());
        }
        if let Ok(mut g) = ACTIVE_SERVICE_SPEC.lock() {
            *g = None;
        }

        let mut svc_w = to_wide_null(&svc_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: svc_w.as_mut_ptr(),
                lpServiceProc: Some(service_main_supervisor),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];

        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "StartServiceCtrlDispatcherW failed (Win32 error {}). '--service' must be launched by the Windows Service Control Manager.",
                err
            ));
        }
        Ok(())
    }

    /// Entry point for a LocalSystem daemon that runs in-process under Windows SCM
    /// (such as `guard-agent`), receiving a shared `stop_requested` flag when SCM stops/shuts down.
    pub fn run_in_process_windows_service<F>(service_name: &str, runner: F) -> Result<(), String>
    where
        F: FnOnce(Arc<AtomicBool>) -> u32 + Send + 'static,
    {
        if let Ok(mut g) = ACTIVE_SERVICE_NAME.lock() {
            *g = Some(service_name.to_string());
        }
        if let Ok(mut g) = IN_PROCESS_RUNNER.lock() {
            *g = Some(Box::new(runner));
        }

        let mut svc_w = to_wide_null(service_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: svc_w.as_mut_ptr(),
                lpServiceProc: Some(service_main_in_process),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];

        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "StartServiceCtrlDispatcherW failed (Win32 error {}). Service '{}' must be launched by the Windows Service Control Manager.",
                err, service_name
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use windows_impl::{
    install_windows_service, install_windows_service_spec, is_elevated, is_running_as_system,
    is_running_from_program_data, is_running_from_program_data_dir, is_service_installed,
    is_service_installed_by_name, prompt_uac_install_service, run_in_process_windows_service,
    run_windows_service, service_name, system_data_base_dir, system_install_target_path,
    uninstall_windows_service, uninstall_windows_service_at,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_spec_and_sanitization_work_cross_platform() {
        assert_eq!(sanitize_service_id("key_fca457b91a9c"), "fca457b91a9c");
        assert_eq!(sanitize_service_id("../bad!id"), "badid");
        assert_eq!(sanitize_service_id("!!!"), "default");

        let spec = ServiceSpec::tether_agent("key_fca457b91a9c", "Kids-PC");
        assert_eq!(spec.service_name, "TetherAgent-fca457b91a9c");
        assert_eq!(spec.display_name, "Tether Remote Agent (Kids-PC)");
        let path_str = spec
            .install_target_path()
            .to_string_lossy()
            .to_ascii_lowercase()
            .replace('/', "\\");
        assert!(path_str.contains(r"tether\agents\fca457b91a9c\tether-agent.exe"));

        let guard_spec = ServiceSpec::new(
            "TetherGuardAgent",
            "TetherGuard Parental Control Agent",
            "LocalSystem policy enforcement and DNS proxy",
            "TetherGuard",
            "guard-agent.exe",
        );
        let guard_path = guard_spec
            .install_target_path()
            .to_string_lossy()
            .to_ascii_lowercase()
            .replace('/', "\\");
        assert!(guard_path.contains(r"tetherguard\guard-agent.exe"));
    }

    #[test]
    fn native_service_runner_query_does_not_panic() {
        let runner = NativeServiceRunner;
        assert!(!runner.is_installed("TetherGuard-NonExistent-Test-Service-99999"));
    }
}
