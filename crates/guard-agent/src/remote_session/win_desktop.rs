#![cfg(windows)]

//! Win32 desktop-switching, persistent GDI capture, and Session-0 -> active-console
//! `SYSTEM` desktop worker spawning helpers for TetherGuard remote assistance.

use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, HANDLE, HLOCAL,
};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject,
    GetDC, GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
    DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, SRCCOPY,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ALL_ACCESS,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop,
    UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId,
    OpenProcessToken, TerminateProcess,
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;
const SDDL_REVISION_1: u32 = 1;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
/// Only LocalSystem (`SY`) may connect to the desktop worker pipe (protected DACL).
const SYSTEM_ONLY_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)";

pub use tether_core::win_service::is_running_as_system;

/// Returns the Windows Terminal Services session ID of the current process (`0` for SCM services).
pub fn current_session_id() -> Option<u32> {
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    if ok != 0 {
        Some(sid)
    } else {
        None
    }
}

/// Returns `true` when running inside Windows Session 0 (where GDI cannot capture user desktops directly).
pub fn is_session_zero() -> bool {
    current_session_id() == Some(0)
}

/// Returns the active physical console session ID, or `None` if unavailable.
pub fn active_console_session_id() -> Option<u32> {
    let sid = unsafe { WTSGetActiveConsoleSessionId() };
    if sid == INVALID_SESSION_ID {
        None
    } else {
        Some(sid)
    }
}

/// Handle to a spawned `--desktop-worker` process running in the active console session.
pub struct SpawnedDesktopWorker {
    process_handle: HANDLE,
    pub session_id: u32,
    pub pid: u32,
}

unsafe impl Send for SpawnedDesktopWorker {}

impl SpawnedDesktopWorker {
    pub fn terminate(&mut self) {
        if !self.process_handle.is_null() {
            unsafe {
                TerminateProcess(self.process_handle, 0);
            }
        }
    }
}

impl Drop for SpawnedDesktopWorker {
    fn drop(&mut self) {
        if !self.process_handle.is_null() {
            unsafe {
                TerminateProcess(self.process_handle, 0);
                CloseHandle(self.process_handle);
            }
            self.process_handle = null_mut();
        }
    }
}

/// Spawn `guard-agent.exe --desktop-worker --desktop-pipe <pipe_name>` inside the active console
/// session with a duplicated `SYSTEM` primary token so parents can see and interact with
/// `WinSta0\Default`, lock screens, and `WinSta0\Winlogon` UAC prompts.
pub fn spawn_desktop_worker_in_active_session(
    exe_path: &Path,
    pipe_name: &str,
) -> Result<SpawnedDesktopWorker, String> {
    let target_session_id = active_console_session_id()
        .ok_or_else(|| "No active console session available for remote desktop".to_string())?;
    let cmd_line = format!(
        "\"{}\" --desktop-worker --desktop-pipe \"{}\"",
        exe_path.display(),
        pipe_name
    );
    let exe_w = to_wide_null(&exe_path.to_string_lossy());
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

        let set_ok = SetTokenInformation(
            dup_token,
            TokenSessionId,
            &target_session_id as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        if set_ok == 0 {
            let err = GetLastError();
            CloseHandle(dup_token);
            return Err(format!(
                "SetTokenInformation(TokenSessionId={}) failed: {}",
                target_session_id, err
            ));
        }

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = desktop_w.as_mut_ptr();

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let create_ok = CreateProcessAsUserW(
            dup_token,
            exe_w.as_ptr(),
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
                target_session_id, err
            ));
        }
        CloseHandle(pi.hThread);
        Ok(SpawnedDesktopWorker {
            process_handle: pi.hProcess,
            session_id: target_session_id,
            pid: pi.dwProcessId,
        })
    }
}

/// Create a `SYSTEM` + `Administrators`-only local Named Pipe for the desktop worker IPC channel.
pub fn create_system_only_pipe_handle(pipe_name: &str) -> Result<HANDLE, String> {
    let pipe_w = to_wide_null(pipe_name);
    let sddl_w = to_wide_null(SYSTEM_ONLY_PIPE_SDDL);
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                GetLastError()
            ));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let handle = CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            256 * 1024,
            256 * 1024,
            0,
            &sa,
        );
        let err = GetLastError();
        LocalFree(sd as HLOCAL);
        if handle == (-1isize as HANDLE) || handle.is_null() {
            return Err(format!("CreateNamedPipeW failed: {}", err));
        }
        Ok(handle)
    }
}

/// Verify via the kernel that the connected named-pipe client process matches the spawned worker PID.
pub fn verify_pipe_client_pid(pipe_handle: HANDLE, expected_pid: u32) -> Result<(), String> {
    let mut client_pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) };
    if ok == 0 {
        return Err(format!(
            "GetNamedPipeClientProcessId failed: {}",
            unsafe { GetLastError() }
        ));
    }
    if client_pid != expected_pid {
        return Err(format!(
            "Desktop worker pipe client PID mismatch: expected {}, got {}",
            expected_pid, client_pid
        ));
    }
    Ok(())
}

/// Detailed result from attempting to attach the calling thread to the active Windows input desktop.
#[derive(Debug, Clone, Default)]
pub struct DesktopSyncStatus {
    pub switched: bool,
    pub access_denied: bool,
    pub set_desktop_error: Option<u32>,
    pub desktop_name: Option<String>,
}

pub fn sync_thread_to_input_desktop() -> bool {
    sync_thread_to_input_desktop_detailed().switched
}

pub fn sync_thread_to_input_desktop_detailed() -> DesktopSyncStatus {
    use std::cell::Cell;
    const DESKTOP_READ_AND_SWITCH: u32 = 0x0001 | 0x0040 | 0x0100;

    thread_local! {
        static OWNED_DESKTOP: Cell<*mut core::ffi::c_void> = const { Cell::new(null_mut()) };
    }

    let mut status = DesktopSyncStatus::default();
    unsafe {
        let mut input_desk = OpenInputDesktop(0, 0, MAXIMUM_ALLOWED);
        if input_desk.is_null() {
            let err1 = GetLastError();
            input_desk = OpenInputDesktop(0, 0, DESKTOP_READ_AND_SWITCH);
            if input_desk.is_null() {
                let err2 = GetLastError();
                if err1 == ERROR_ACCESS_DENIED || err2 == ERROR_ACCESS_DENIED {
                    status.access_denied = true;
                }
                return status;
            }
        }
        let current_desk = GetThreadDesktop(GetCurrentThreadId());
        let cur_name = desktop_name(current_desk);
        let inp_name = desktop_name(input_desk);
        let same_name = match (&cur_name, &inp_name) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        if same_name {
            status.desktop_name = cur_name;
            CloseDesktop(input_desk);
            return status;
        }
        let switched = SetThreadDesktop(input_desk) != 0;
        if switched {
            OWNED_DESKTOP.with(|slot| {
                let prev = slot.replace(input_desk);
                if !prev.is_null() {
                    CloseDesktop(prev);
                }
            });
            status.switched = true;
            status.desktop_name = inp_name;
        } else {
            status.set_desktop_error = Some(GetLastError());
            status.desktop_name = cur_name;
            CloseDesktop(input_desk);
        }
    }
    status
}

/// Persistent Win32 GDI capturer backed by a reusable top-down 32-bit `CreateDIBSection`.
#[cfg(feature = "desktop")]
pub struct Win32GdiCapturer {
    hdc_mem: HDC,
    hbitmap: HBITMAP,
    prev_obj: HGDIOBJ,
    bits_ptr: *const u8,
    width: u32,
    height: u32,
}

#[cfg(feature = "desktop")]
impl Win32GdiCapturer {
    pub fn new(width: u32, height: u32) -> Result<Self, (u32, String)> {
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err((0, format!("Invalid capture dimensions {}x{}", width, height)));
        }
        unsafe {
            let hdc_screen = GetDC(null_mut());
            if hdc_screen.is_null() {
                let err = GetLastError();
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("GetDC(NULL) failed (Win32 error {})", err),
                ));
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            if hdc_mem.is_null() {
                let err = GetLastError();
                ReleaseDC(null_mut(), hdc_screen);
                return Err((err, format!("CreateCompatibleDC failed (Win32 error {})", err)));
            }

            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            };

            let mut bits_raw: *mut core::ffi::c_void = null_mut();
            let hbitmap = CreateDIBSection(
                hdc_screen,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits_raw,
                null_mut(),
                0,
            );
            ReleaseDC(null_mut(), hdc_screen);
            if hbitmap.is_null() || bits_raw.is_null() {
                let err = GetLastError();
                if !hbitmap.is_null() {
                    DeleteObject(hbitmap as HGDIOBJ);
                }
                DeleteDC(hdc_mem);
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!(
                        "CreateDIBSection({}x{}) failed (Win32 error {})",
                        width, height, err
                    ),
                ));
            }

            let prev_obj = SelectObject(hdc_mem, hbitmap as HGDIOBJ);
            if prev_obj.is_null() {
                let err = GetLastError();
                DeleteObject(hbitmap as HGDIOBJ);
                DeleteDC(hdc_mem);
                return Err((err, format!("SelectObject failed (Win32 error {})", err)));
            }

            Ok(Self {
                hdc_mem,
                hbitmap,
                prev_obj,
                bits_ptr: bits_raw as *const u8,
                width,
                height,
            })
        }
    }

    #[inline]
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn capture_into_dib(&mut self, x: i32, y: i32) -> Result<(), (u32, String)> {
        unsafe {
            let hdc_screen = GetDC(null_mut());
            if hdc_screen.is_null() {
                let err = GetLastError();
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("GetDC(NULL) failed (Win32 error {})", err),
                ));
            }
            let w = self.width as i32;
            let h = self.height as i32;
            let mut blt_ok = BitBlt(self.hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY);
            if blt_ok == 0 {
                blt_ok = BitBlt(
                    self.hdc_mem,
                    0,
                    0,
                    w,
                    h,
                    hdc_screen,
                    x,
                    y,
                    SRCCOPY | CAPTUREBLT,
                );
            }
            let err = if blt_ok == 0 { GetLastError() } else { 0 };
            ReleaseDC(null_mut(), hdc_screen);
            if blt_ok == 0 {
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("BitBlt failed (Win32 error {})", err),
                ));
            }
            Ok(())
        }
    }

    #[inline]
    pub fn as_bgra_slice(&self) -> &[u8] {
        let len = (self.width as usize) * (self.height as usize) * 4;
        unsafe { std::slice::from_raw_parts(self.bits_ptr, len) }
    }
}

#[cfg(feature = "desktop")]
impl Drop for Win32GdiCapturer {
    fn drop(&mut self) {
        unsafe {
            if !self.hdc_mem.is_null() && !self.prev_obj.is_null() {
                SelectObject(self.hdc_mem, self.prev_obj);
            }
            if !self.hbitmap.is_null() {
                DeleteObject(self.hbitmap as HGDIOBJ);
            }
            if !self.hdc_mem.is_null() {
                DeleteDC(self.hdc_mem);
            }
        }
    }
}

#[cfg(feature = "desktop")]
pub fn capture_rect_win32_bgra(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, (u32, String)> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err((0, format!("Invalid capture dimensions {}x{}", width, height)));
    }
    let w = width as i32;
    let h = height as i32;

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { ReleaseDC(null_mut(), self.0) };
            }
        }
    }
    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DeleteDC(self.0) };
            }
        }
    }
    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DeleteObject(self.0 as HGDIOBJ) };
            }
        }
    }

    unsafe {
        let hdc_screen = GetDC(null_mut());
        if hdc_screen.is_null() {
            let err = GetLastError();
            return Err((
                if err == 0 { ERROR_INVALID_HANDLE } else { err },
                format!("GetDC(NULL) failed (Win32 error {})", err),
            ));
        }
        let _screen_guard = ScreenDcGuard(hdc_screen);

        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_null() {
            let err = GetLastError();
            return Err((err, format!("CreateCompatibleDC failed (Win32 error {})", err)));
        }
        let _mem_guard = MemDcGuard(hdc_mem);

        let hbitmap = CreateCompatibleBitmap(hdc_screen, w, h);
        if hbitmap.is_null() {
            let err = GetLastError();
            return Err((
                err,
                format!("CreateCompatibleBitmap({}x{}) failed (Win32 error {})", w, h, err),
            ));
        }
        let _bmp_guard = BitmapGuard(hbitmap);

        let prev_obj = SelectObject(hdc_mem, hbitmap as HGDIOBJ);
        if prev_obj.is_null() {
            let err = GetLastError();
            return Err((err, format!("SelectObject failed (Win32 error {})", err)));
        }

        let mut blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY);
        if blt_ok == 0 {
            blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY | CAPTUREBLT);
        }
        if blt_ok == 0 {
            let err = GetLastError();
            SelectObject(hdc_mem, prev_obj);
            return Err((
                if err == 0 { ERROR_INVALID_HANDLE } else { err },
                format!("BitBlt failed (Win32 error {})", err),
            ));
        }

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let mut buf = vec![0u8; (width as usize) * (height as usize) * 4];
        let lines = GetDIBits(
            hdc_mem,
            hbitmap,
            0,
            height,
            buf.as_mut_ptr() as *mut _,
            &mut bmi,
            DIB_RGB_COLORS,
        );
        SelectObject(hdc_mem, prev_obj);

        if lines == 0 {
            let err = GetLastError();
            return Err((err, format!("GetDIBits failed (Win32 error {})", err)));
        }
        Ok(buf)
    }
}

#[cfg(feature = "desktop")]
pub fn capture_rect_on_fresh_desktop_thread_bgra(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, (u32, String)> {
    let handle = std::thread::Builder::new()
        .name("tg-gdi-capture".to_string())
        .spawn(move || {
            let sync = sync_thread_to_input_desktop_detailed();
            if sync.access_denied {
                return Err((
                    ERROR_ACCESS_DENIED,
                    "OpenInputDesktop denied (secure desktop active)".to_string(),
                ));
            }
            capture_rect_win32_bgra(x, y, width, height)
        })
        .map_err(|e| (0, format!("Failed to spawn capture thread: {}", e)))?;

    handle
        .join()
        .unwrap_or_else(|_| Err((0, "Capture helper thread panicked".to_string())))
}

unsafe fn desktop_name(hdesk: *mut core::ffi::c_void) -> Option<String> {
    if hdesk.is_null() {
        return None;
    }
    let mut needed: u32 = 0;
    GetUserObjectInformationW(hdesk, UOI_NAME as i32, null_mut(), 0, &mut needed);
    if needed == 0 || needed > 4096 {
        return None;
    }
    let mut buf = vec![0u16; (needed as usize + 1) / 2];
    if GetUserObjectInformationW(
        hdesk,
        UOI_NAME as i32,
        buf.as_mut_ptr() as *mut _,
        needed,
        &mut needed,
    ) == 0
    {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}
