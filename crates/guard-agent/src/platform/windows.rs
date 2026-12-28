//! Native Windows (`#[cfg(windows)]`) `HostPlatform` implementation.
//!
//! Strictly isolates all Win32 / WTS / LSA / WinVerifyTrust / NetApi / DNS adapter FFI calls
//! so `cargo test --workspace` compiles and passes identically on Windows and Linux.

use crate::error::AgentError;
use crate::platform::{
    compute_file_sha256_streaming, is_vpn_or_tunnel_interface_name, scan_downloads_dir,
    ActiveSession, DownloadedFileInfo, HostBootInfo, HostPlatform, NetworkInterfaceInfo,
    RunningProcess,
};
use guard_policy::{normalize_sid, DiscoveredAccount, HardwareCurfewActions, ADMIN_GROUP_SID};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr};
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr::{null, null_mut};

use windows_sys::core::{BOOL, GUID};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, HWND, LPARAM, MAX_PATH};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserEnum, NetUserGetLocalGroups, FILTER_NORMAL_ACCOUNT,
    LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_Success,
    USER_INFO_1, USER_PRIV_ADMIN,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertGetNameStringW, CryptMsgClose,
    CryptQueryObject, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountNameW, TokenGroups, TokenUser, PSID, SID_NAME_USE,
    TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSDisconnectSession, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSQueryUserToken,
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess, CREATE_NO_WINDOW,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetSystemMetrics, GetWindowThreadProcessId, PostMessageW, SM_CLEANBOOT, WM_CLOSE,
};

const WTS_USER_NAME: i32 = 5;
const WTS_DOMAIN_NAME: i32 = 7;
const DRIVE_REMOVABLE: u32 = 2;

/// `WINTRUST_ACTION_GENERIC_VERIFY_V2` (`{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}`).
const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11d0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut out_ptr: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut out_ptr) == 0 || out_ptr.is_null() {
        return None;
    }
    let text = wide_ptr_to_string(out_ptr);
    LocalFree(out_ptr as HLOCAL);
    Some(normalize_sid(&text))
}

fn lookup_account_sid(account_name: &str) -> Option<String> {
    let name_w = to_wide_null(account_name);
    let mut sid_size: u32 = 0;
    let mut domain_size: u32 = 0;
    let mut sid_use: SID_NAME_USE = 0;
    unsafe {
        LookupAccountNameW(
            null(),
            name_w.as_ptr(),
            null_mut(),
            &mut sid_size,
            null_mut(),
            &mut domain_size,
            &mut sid_use,
        );
        if sid_size == 0 {
            return None;
        }
        let mut sid_buf = vec![0u8; sid_size as usize];
        let mut dom_buf = vec![0u16; domain_size.max(1) as usize];
        let ok = LookupAccountNameW(
            null(),
            name_w.as_ptr(),
            sid_buf.as_mut_ptr() as PSID,
            &mut sid_size,
            dom_buf.as_mut_ptr(),
            &mut domain_size,
            &mut sid_use,
        );
        if ok == 0 {
            return None;
        }
        sid_to_string(sid_buf.as_mut_ptr() as PSID)
    }
}

/// Resolve a Windows system executable under `%SystemRoot%\System32\` so SYSTEM-context
/// subprocess launches never fall back to the agent's application directory or untrusted `PATH`.
pub fn windows_system32_exe(rel_path: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    root.join("System32").join(rel_path)
}

/// Extract `(user_sid, group_sids)` from a Windows access token handle.
pub(crate) unsafe fn read_token_sid_and_groups(token: HANDLE) -> Option<(String, Vec<String>)> {
    let mut user_len: u32 = 0;
    GetTokenInformation(token, TokenUser, null_mut(), 0, &mut user_len);
    if user_len == 0 {
        return None;
    }
    let mut user_buf = vec![0u64; (user_len as usize).div_ceil(8)];
    if GetTokenInformation(
        token,
        TokenUser,
        user_buf.as_mut_ptr() as *mut c_void,
        user_len,
        &mut user_len,
    ) == 0
    {
        return None;
    }
    let token_user = &*(user_buf.as_ptr() as *const TOKEN_USER);
    let user_sid = sid_to_string(token_user.User.Sid)?;

    let mut groups = Vec::new();
    let mut grp_len: u32 = 0;
    GetTokenInformation(token, TokenGroups, null_mut(), 0, &mut grp_len);
    if grp_len > 0 {
        let mut grp_buf = vec![0u64; (grp_len as usize).div_ceil(8)];
        if GetTokenInformation(
            token,
            TokenGroups,
            grp_buf.as_mut_ptr() as *mut c_void,
            grp_len,
            &mut grp_len,
        ) != 0
        {
            let tg = &*(grp_buf.as_ptr() as *const TOKEN_GROUPS);
            let count = tg.GroupCount as usize;
            let entries = std::slice::from_raw_parts(tg.Groups.as_ptr(), count);
            for entry in entries {
                if let Some(gsid) = sid_to_string(entry.Sid) {
                    groups.push(gsid);
                }
            }
        }
    }
    Some((user_sid, groups))
}

/// Look up the `(session_id, user_sid, group_sids)` of any running Windows process ID.
pub fn query_process_identity(pid: u32) -> Option<(u32, String, Vec<String>)> {
    unsafe {
        let mut session_id: u32 = 0;
        if ProcessIdToSessionId(pid, &mut session_id) == 0 {
            return None;
        }
        let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc_h.is_null() {
            return None;
        }
        let mut token: HANDLE = null_mut();
        let ok = OpenProcessToken(proc_h, TOKEN_QUERY, &mut token);
        CloseHandle(proc_h);
        if ok == 0 || token.is_null() {
            return None;
        }
        let res = read_token_sid_and_groups(token);
        CloseHandle(token);
        res.map(|(sid, groups)| (session_id, sid, groups))
    }
}

fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc_h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; MAX_PATH as usize * 4];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(proc_h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(proc_h);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    }
}

fn is_path_on_removable_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    let root = format!("{}:\\", bytes[0] as char);
    let root_w = to_wide_null(&root);
    unsafe { GetDriveTypeW(root_w.as_ptr()) == DRIVE_REMOVABLE }
}

fn query_wts_string(session_id: u32, info_class: i32) -> String {
    unsafe {
        let mut ptr: *mut u16 = null_mut();
        let mut bytes: u32 = 0;
        let ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            info_class,
            &mut ptr,
            &mut bytes,
        );
        if ok == 0 || ptr.is_null() {
            return String::new();
        }
        let text = wide_ptr_to_string(ptr);
        WTSFreeMemory(ptr as *mut c_void);
        text
    }
}

/// Native Windows `HostPlatform` backed by Win32/WTS/LSA/WinVerifyTrust APIs.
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

    fn list_active_ipv4_interface_names() -> Vec<String> {
        let out = match Command::new(windows_system32_exe("netsh.exe"))
            .args(["interface", "ipv4", "show", "interfaces"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(o) if o.status.success() => o,
            _ => return Vec::new(),
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut names = Vec::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.contains("connected") {
                continue;
            }
            // Columns: Idx  Met  MTU  State  Name...
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 5 && parts[3].eq_ignore_ascii_case("connected") {
                let name = parts[4..].join(" ");
                if !name.to_ascii_lowercase().contains("loopback") {
                    names.push(name);
                }
            }
        }
        names
    }
}

impl HostPlatform for NativeHostPlatform {
    fn list_local_accounts(&self) -> Result<Vec<DiscoveredAccount>, AgentError> {
        let mut accounts = Vec::new();
        unsafe {
            let mut buf: *mut u8 = null_mut();
            let mut entries_read: u32 = 0;
            let mut total_entries: u32 = 0;
            let mut resume_handle: u32 = 0;
            let status = NetUserEnum(
                null(),
                1,
                FILTER_NORMAL_ACCOUNT,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut entries_read,
                &mut total_entries,
                &mut resume_handle,
            );
            if status != NERR_Success || buf.is_null() {
                return Err(AgentError::Platform(format!(
                    "NetUserEnum failed with status {}",
                    status
                )));
            }
            let slice = std::slice::from_raw_parts(
                buf as *const USER_INFO_1,
                entries_read as usize,
            );
            for info in slice {
                let username = wide_ptr_to_string(info.usri1_name);
                if username.is_empty() {
                    continue;
                }
                let sid = match lookup_account_sid(&username) {
                    Some(s) => s,
                    None => continue,
                };
                let mut is_admin = info.usri1_priv == USER_PRIV_ADMIN;
                let mut group_sids = Vec::new();

                // Enumerate local groups for this account to catch S-1-5-32-544 membership explicitly.
                let user_w = to_wide_null(&username);
                let mut grp_buf: *mut u8 = null_mut();
                let mut grp_read: u32 = 0;
                let mut grp_total: u32 = 0;
                let g_status = NetUserGetLocalGroups(
                    null(),
                    user_w.as_ptr(),
                    0,
                    LG_INCLUDE_INDIRECT,
                    &mut grp_buf,
                    MAX_PREFERRED_LENGTH,
                    &mut grp_read,
                    &mut grp_total,
                );
                if g_status == NERR_Success && !grp_buf.is_null() {
                    let groups = std::slice::from_raw_parts(
                        grp_buf as *const LOCALGROUP_USERS_INFO_0,
                        grp_read as usize,
                    );
                    for g in groups {
                        let gname = wide_ptr_to_string(g.lgrui0_name);
                        if let Some(gsid) = lookup_account_sid(&gname) {
                            if gsid == ADMIN_GROUP_SID {
                                is_admin = true;
                            }
                            group_sids.push(gsid);
                        } else {
                            // Fail closed on unresolvable/localized group names (e.g. non-English Administrators).
                            tracing::warn!(
                                username = %username,
                                group = %gname,
                                "Failed to resolve local group SID; failing closed by marking account admin-exempt"
                            );
                            is_admin = true;
                            if gname.eq_ignore_ascii_case("Administrators") {
                                group_sids.push(ADMIN_GROUP_SID.to_string());
                            }
                        }
                    }
                    NetApiBufferFree(grp_buf as *const c_void);
                } else {
                    tracing::warn!(
                        username = %username,
                        status = g_status,
                        "NetUserGetLocalGroups failed; failing closed by marking account admin-exempt"
                    );
                    is_admin = true;
                }

                accounts.push(DiscoveredAccount {
                    sid,
                    username,
                    machine_id: self.machine_id.clone(),
                    is_admin,
                    group_sids,
                });
            }
            NetApiBufferFree(buf as *const c_void);
        }
        Ok(accounts)
    }

    fn list_active_sessions(&self) -> Result<Vec<ActiveSession>, AgentError> {
        let mut sessions = Vec::new();
        let active_console_id = unsafe { WTSGetActiveConsoleSessionId() };

        unsafe {
            let mut ptr: *mut WTS_SESSION_INFOW = null_mut();
            let mut count: u32 = 0;
            if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut ptr, &mut count) == 0
                || ptr.is_null()
            {
                return Ok(sessions);
            }
            let slice = std::slice::from_raw_parts(ptr, count as usize);
            for sess in slice {
                if sess.SessionId == 0 {
                    continue; // Session 0 is non-interactive services.
                }
                let username = query_wts_string(sess.SessionId, WTS_USER_NAME);
                if username.is_empty() {
                    continue;
                }
                let domain = query_wts_string(sess.SessionId, WTS_DOMAIN_NAME);
                let full_name = if domain.is_empty() {
                    username.clone()
                } else {
                    format!("{}\\{}", domain, username)
                };

                // Prefer direct WTSQueryUserToken (available under LocalSystem) for authoritative SID & group SIDs.
                let mut token: HANDLE = null_mut();
                let (sid, group_sids, is_admin) = if WTSQueryUserToken(sess.SessionId, &mut token) != 0
                    && !token.is_null()
                {
                    let parsed = read_token_sid_and_groups(token);
                    CloseHandle(token);
                    match parsed {
                        Some((s, groups)) => {
                            let admin = groups.iter().any(|g| g == ADMIN_GROUP_SID);
                            (s, groups, admin)
                        }
                        None => continue,
                    }
                } else if let Some(s) = lookup_account_sid(&full_name)
                    .or_else(|| lookup_account_sid(&username))
                {
                    (s, Vec::new(), false)
                } else {
                    continue;
                };

                sessions.push(ActiveSession {
                    session_id: sess.SessionId,
                    account: DiscoveredAccount {
                        sid,
                        username: full_name,
                        machine_id: self.machine_id.clone(),
                        is_admin,
                        group_sids,
                    },
                    is_console_active: sess.SessionId == active_console_id,
                    is_locked: sess.State != WTSActive,
                });
            }
            WTSFreeMemory(ptr as *mut c_void);
        }

        Ok(sessions)
    }

    fn list_processes(&self) -> Result<Vec<RunningProcess>, AgentError> {
        let mut sys = sysinfo::System::new().map_err(|e| AgentError::Platform(e.to_string()))?;
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut seen = HashSet::new();
        let mut exe_by_pid: HashMap<u32, String> = HashMap::new();
        let mut out = Vec::new();
        for (pid, proc_info) in sys.processes() {
            let raw_pid = pid.as_u32();
            if raw_pid == 0 || !seen.insert(raw_pid) {
                continue;
            }
            let exe_path = query_process_image_path(raw_pid)
                .or_else(|| proc_info.exe().map(|p| p.to_string_lossy().into_owned()));
            let Some(exe_path) = exe_path else {
                continue;
            };
            exe_by_pid.insert(raw_pid, exe_path.clone());
            let mut session_id: u32 = 0;
            unsafe {
                let _ = ProcessIdToSessionId(raw_pid, &mut session_id);
            }
            let owner_sid = query_process_identity(raw_pid).map(|(_, sid, _)| sid);
            let is_removable_drive = is_path_on_removable_drive(&exe_path);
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
                session_id,
                owner_sid,
                exe_path,
                is_removable_drive,
                parent_pid,
                parent_exe_path: None,
                cmdline,
            });
        }
        for proc_entry in &mut out {
            if let Some(ppid) = proc_entry.parent_pid {
                proc_entry.parent_exe_path = exe_by_pid
                    .get(&ppid)
                    .cloned()
                    .or_else(|| query_process_image_path(ppid));
            }
        }
        Ok(out)
    }

    fn compute_file_sha256(&self, path: &Path) -> Result<Option<String>, AgentError> {
        compute_file_sha256_streaming(path)
    }

    fn verify_authenticode_publisher(&self, path: &Path) -> Option<String> {
        let path_str = path.to_string_lossy();
        let path_w = to_wide_null(&path_str);
        unsafe {
            let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
            file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
            file_info.pcwszFilePath = path_w.as_ptr();

            let mut trust_data: WINTRUST_DATA = std::mem::zeroed();
            trust_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
            trust_data.dwUIChoice = WTD_UI_NONE;
            trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
            trust_data.dwUnionChoice = WTD_CHOICE_FILE;
            trust_data.Anonymous = WINTRUST_DATA_0 {
                pFile: &mut file_info,
            };
            trust_data.dwStateAction = WTD_STATEACTION_VERIFY;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(
                null_mut(),
                &mut action,
                &mut trust_data as *mut WINTRUST_DATA as *mut c_void,
            );
            trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(
                null_mut(),
                &mut action,
                &mut trust_data as *mut WINTRUST_DATA as *mut c_void,
            );

            if status != 0 {
                return None;
            }

            // Signature chain verified: extract leaf signer's Simple Display Name via CryptQueryObject.
            let mut store: *mut c_void = null_mut();
            let mut msg: *mut c_void = null_mut();
            let ok = CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                path_w.as_ptr() as *const c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut store,
                &mut msg,
                null_mut(),
            );
            if ok == 0 || store.is_null() {
                if !msg.is_null() {
                    CryptMsgClose(msg);
                }
                return None;
            }

            let mut publisher: Option<String> = None;
            let cert_ctx = CertEnumCertificatesInStore(store, null());
            if !cert_ctx.is_null() {
                let mut name_buf = [0u16; 256];
                let chars = CertGetNameStringW(
                    cert_ctx,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    null(),
                    name_buf.as_mut_ptr(),
                    name_buf.len() as u32,
                );
                if chars > 1 {
                    let s = String::from_utf16_lossy(&name_buf[..(chars as usize - 1)]);
                    if !s.trim().is_empty() {
                        publisher = Some(s.trim().to_string());
                    }
                }
            }
            CertCloseStore(store, 0);
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
            publisher
        }
    }

    fn request_graceful_close(&self, pid: u32) -> Result<bool, AgentError> {
        if pid == std::process::id() {
            return Err(AgentError::Platform(
                "Refusing to close self guard-agent process".to_string(),
            ));
        }
        struct CloseCtx {
            target_pid: u32,
            posted: usize,
        }
        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &mut *(lparam as *mut CloseCtx);
            let mut win_pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut win_pid);
            if win_pid == ctx.target_pid {
                if PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0 {
                    ctx.posted += 1;
                }
            }
            1
        }
        let mut ctx = CloseCtx {
            target_pid: pid,
            posted: 0,
        };
        unsafe {
            EnumWindows(Some(enum_cb), &mut ctx as *mut CloseCtx as LPARAM);
        }
        if ctx.posted > 0 {
            return Ok(true);
        }
        // Fallback for Session 0 LocalSystem service -> user-session GUI/console apps.
        let status = Command::new(windows_system32_exe("taskkill.exe"))
            .args(["/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        Ok(status)
    }

    fn terminate_process(&self, pid: u32) -> Result<(), AgentError> {
        if pid == std::process::id() {
            return Err(AgentError::Platform(
                "Refusing to terminate self guard-agent process".to_string(),
            ));
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return Err(AgentError::Platform(format!(
                    "OpenProcess(PROCESS_TERMINATE, pid={}) failed",
                    pid
                )));
            }
            let ok = TerminateProcess(handle, 1);
            CloseHandle(handle);
            if ok == 0 {
                return Err(AgentError::Platform(format!(
                    "TerminateProcess(pid={}) failed",
                    pid
                )));
            }
        }
        Ok(())
    }

    fn lock_session(&self, session_id: u32) -> Result<(), AgentError> {
        unsafe {
            if WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, session_id, 0) == 0 {
                return Err(AgentError::Platform(format!(
                    "WTSDisconnectSession(session={}) failed",
                    session_id
                )));
            }
        }
        Ok(())
    }

    fn apply_hardware_curfew(
        &self,
        session_id: u32,
        actions: HardwareCurfewActions,
    ) -> Result<(), AgentError> {
        tracing::info!(
            session_id,
            disable_mic = actions.disable_mic,
            disable_webcam = actions.disable_webcam,
            mute_audio = actions.mute_audio,
            "Applying Windows hardware curfew state"
        );
        // Hardware privacy switches (Camera/Microphone consent policy) are enforced per-machine/session
        // via Windows CapabilityAccessManager registry keys when running as LocalSystem.
        if actions.disable_webcam || actions.disable_mic {
            let cam_val = if actions.disable_webcam { "Deny" } else { "Allow" };
            let mic_val = if actions.disable_mic { "Deny" } else { "Allow" };
            let _ = Command::new(windows_system32_exe("reg.exe"))
                .args([
                    "add",
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
                    "/v",
                    "Value",
                    "/t",
                    "REG_SZ",
                    "/d",
                    cam_val,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let _ = Command::new(windows_system32_exe("reg.exe"))
                .args([
                    "add",
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
                    "/v",
                    "Value",
                    "/t",
                    "REG_SZ",
                    "/d",
                    mic_val,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
        Ok(())
    }

    fn flush_dns_cache(&self) -> Result<(), AgentError> {
        let out = Command::new(windows_system32_exe("ipconfig.exe"))
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !out.status.success() {
            return Err(AgentError::Platform(
                "ipconfig /flushdns returned non-zero status".to_string(),
            ));
        }
        Ok(())
    }

    fn set_system_dns(&self, dns_addrs: &[IpAddr]) -> Result<(), AgentError> {
        let ipv4s: Vec<String> = dns_addrs
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(v4.to_string()),
                IpAddr::V6(_) => None,
            })
            .collect();
        if ipv4s.is_empty() {
            return Ok(());
        }
        for iface in Self::list_active_ipv4_interface_names() {
            let primary = Command::new(windows_system32_exe("netsh.exe"))
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &format!("name={}", iface),
                    "source=static",
                    &format!("address={}", ipv4s[0]),
                    "validate=no",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            if !primary.status.success() {
                return Err(AgentError::Platform(format!(
                    "netsh set dnsservers failed on '{}'",
                    iface
                )));
            }
            for (idx, extra) in ipv4s.iter().enumerate().skip(1) {
                let _ = Command::new(windows_system32_exe("netsh.exe"))
                    .args([
                        "interface",
                        "ipv4",
                        "add",
                        "dnsservers",
                        &format!("name={}", iface),
                        &format!("address={}", extra),
                        &format!("index={}", idx + 1),
                        "validate=no",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
            }
        }
        let _ = self.flush_dns_cache();
        Ok(())
    }

    fn restore_fallback_dns(&self, fallback_addrs: &[IpAddr]) -> Result<(), AgentError> {
        if fallback_addrs.is_empty() {
            for iface in Self::list_active_ipv4_interface_names() {
                let _ = Command::new(windows_system32_exe("netsh.exe"))
                    .args([
                        "interface",
                        "ipv4",
                        "set",
                        "dnsservers",
                        &format!("name={}", iface),
                        "source=dhcp",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
            }
            let _ = self.flush_dns_cache();
            return Ok(());
        }
        self.set_system_dns(fallback_addrs)
    }

    fn list_network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>, AgentError> {
        let mut out = Vec::new();
        if let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() {
            for (raw_name, data) in &networks {
                let name = raw_name.to_string_lossy().into_owned();
                let is_up = !data.ip_networks().is_empty()
                    || data.total_received() > 0
                    || data.total_transmitted() > 0;
                let is_vpn = is_vpn_or_tunnel_interface_name(&name, &name);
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
        let clean_boot = unsafe { GetSystemMetrics(SM_CLEANBOOT) };
        let (safe_mode, safe_mode_detail) = match clean_boot {
            1 => (true, Some("Windows Safe Mode (Fail-safe boot)".to_string())),
            2 => (
                true,
                Some("Windows Safe Mode with Networking".to_string()),
            ),
            _ => (false, None),
        };
        Ok(HostBootInfo {
            safe_mode,
            safe_mode_detail,
            uptime_secs: sysinfo::System::uptime().unwrap_or(0),
        })
    }

    fn list_user_downloads(
        &self,
        _user_sid: &str,
        username: &str,
        extensions: &[String],
    ) -> Result<Vec<DownloadedFileInfo>, AgentError> {
        let leaf = username
            .rsplit('\\')
            .next()
            .unwrap_or(username)
            .trim();
        if leaf.is_empty() || leaf.contains("..") {
            return Ok(Vec::new());
        }
        let dir = std::path::PathBuf::from(r"C:\Users")
            .join(leaf)
            .join("Downloads");
        Ok(scan_downloads_dir(&dir, extensions))
    }
}
