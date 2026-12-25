#![cfg(windows)]

//! Windows SCM lifecycle (delegated to `tether_core::win_service`) plus Win32 GDI/desktop
//! capture helpers specific to `tether-agent`'s remote desktop pipeline.

pub use tether_core::win_service::{
    install_windows_service, is_elevated, is_running_as_system, is_running_from_program_data,
    is_service_installed, is_service_installed_by_name, prompt_uac_install_service,
    run_windows_service, service_name, system_data_base_dir, system_install_target_path,
    uninstall_windows_service, SERVICE_WORKER_UPDATED_EXIT_CODE,
};

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
#[cfg(feature = "desktop")]
use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;
#[cfg(feature = "desktop")]
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject,
    GetDC, GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
    DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, SRCCOPY,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop,
    UOI_NAME,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// Detailed result from attempting to attach the calling thread to the active Windows input desktop.
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct DesktopSyncStatus {
    pub switched: bool,
    pub access_denied: bool,
    pub set_desktop_error: Option<u32>,
    pub desktop_name: Option<String>,
}

/// Attaches the calling thread to the currently active Windows input desktop
/// (`WinSta0\Default`, `WinSta0\Winlogon` for the logon/lock screen & UAC prompts, or screensaver)
/// whenever the active desktop differs from the thread's current desktop.
/// Returns `true` if the thread switched to a different desktop.
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub fn sync_thread_to_input_desktop() -> bool {
    sync_thread_to_input_desktop_detailed().switched
}

#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub fn sync_thread_to_input_desktop_detailed() -> DesktopSyncStatus {
    use std::cell::Cell;
    const DESKTOP_READ_AND_SWITCH: u32 = 0x0001 | 0x0040 | 0x0100; // READOBJECTS | ENUMERATE | SWITCHDESKTOP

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
            // Only close a desktop handle that we previously opened via OpenInputDesktop;
            // never close the system-owned handle returned by GetThreadDesktop.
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
                biHeight: -(height as i32), // top-down DIB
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

/// Captures a screen rectangle directly via Win32 GDI (`GetDC(NULL)` + `BitBlt`),
/// returning tightly packed BGRA pixels (`width * height * 4`) with no channel-swap overhead.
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
                unsafe {
                    ReleaseDC(null_mut(), self.0);
                }
            }
        }
    }
    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
    }
    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteObject(self.0 as HGDIOBJ);
                }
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
                format!(
                    "CreateCompatibleBitmap({}x{}) failed (Win32 error {})",
                    w, h, err
                ),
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
            biHeight: -h, // top-down DIB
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

/// Captures a screen rectangle on a brand-new OS thread with no prior USER/GDI desktop
/// affinity, ensuring `SetThreadDesktop` cannot fail with `ERROR_BUSY` when switching
/// between `WinSta0\Default` and `WinSta0\Winlogon`. Returns BGRA pixels.
#[cfg(feature = "desktop")]
pub fn capture_rect_on_fresh_desktop_thread_bgra(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, (u32, String)> {
    let handle = std::thread::Builder::new()
        .name("tether-gdi-capture".to_string())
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

#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_and_system_path_are_sanitized() {
        assert_eq!(service_name("key_fca457b91a9c"), "TetherAgent-fca457b91a9c");
        assert_eq!(service_name("../bad!id"), "TetherAgent-badid");
        let p = system_install_target_path("key_fca457b91a9c");
        let s = p.to_string_lossy().to_ascii_lowercase();
        assert!(s.contains(r"tether\agents\fca457b91a9c\tether-agent.exe"));
    }
}
