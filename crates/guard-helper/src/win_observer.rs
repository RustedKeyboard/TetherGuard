use crate::error::HelperError;
use crate::observer::{ActivitySample, ForegroundSnapshot};
use guard_policy::extract_basename;
use std::ptr::null_mut;
use windows::Win32::Media::Audio::Endpoints::IAudioMeterInformation;
use windows::Win32::Media::Audio::{eConsole, eRender, IMMDeviceEnumerator, MMDeviceEnumerator};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
};
use windows_sys::Win32::Foundation::{CloseHandle, HWND};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
};

/// Minimum WASAPI peak meter amplitude treated as active audio/video playback.
const AUDIO_PEAK_THRESHOLD: f32 = 0.005;

/// Sample the current interactive Windows desktop session:
/// - foreground window title & process basename
/// - keyboard/mouse idle seconds via `GetLastInputInfo`
/// - active audio playback via WASAPI `IAudioMeterInformation`
pub fn sample_windows_activity() -> Result<ActivitySample, HelperError> {
    let fg = query_foreground_window();
    let idle_secs = query_idle_seconds();
    let audio_playing = query_wasapi_audio_playing();

    Ok(ActivitySample {
        active_window_title: fg.window_title,
        active_process_name: fg.process_name,
        idle_secs,
        audio_playing,
    })
}

/// Query foreground window handle, title, PID, and executable basename.
pub fn query_foreground_window() -> ForegroundSnapshot {
    unsafe {
        let hwnd: HWND = GetForegroundWindow();
        if hwnd.is_null() {
            return ForegroundSnapshot::default();
        }
        let mut title_buf = [0u16; 512];
        let title_len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        let window_title = if title_len > 0 {
            String::from_utf16_lossy(&title_buf[..title_len as usize])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let process_name = if pid != 0 {
            query_process_basename(pid).unwrap_or_default()
        } else {
            String::new()
        };

        ForegroundSnapshot {
            window_title,
            process_name,
            pid,
        }
    }
}

fn query_process_basename(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut path_buf = [0u16; 1024];
        let mut len: u32 = path_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&path_buf[..len as usize]);
        Some(extract_basename(&full).to_string())
    }
}

fn query_idle_seconds() -> u64 {
    unsafe {
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut lii) == 0 {
            return 0;
        }
        // `LASTINPUTINFO.dwTime` is a 32-bit tick count matching the lower 32 bits of `GetTickCount64`.
        let now_ms_32 = GetTickCount64() as u32;
        let elapsed_ms = now_ms_32.wrapping_sub(lii.dwTime) as u64;
        elapsed_ms / 1000
    }
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init_mta() -> Self {
        let hr = unsafe { CoInitializeEx(Some(null_mut()), COINIT_MULTITHREADED) };
        // S_OK (0) and S_FALSE (1) require a matching CoUninitialize; RPC_E_CHANGED_MODE does not.
        Self {
            should_uninit: hr.is_ok(),
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

fn query_wasapi_audio_playing() -> bool {
    let _com = ComGuard::init_mta();
    let result: windows::core::Result<f32> = (|| unsafe {
        let enumerator: IMMDeviceEnumerator =
            CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
        let device = enumerator.GetDefaultAudioEndpoint(eRender, eConsole)?;
        let meter: IAudioMeterInformation = device.Activate(CLSCTX_ALL, None)?;
        meter.GetPeakValue()
    })();

    match result {
        Ok(peak) => peak > AUDIO_PEAK_THRESHOLD,
        Err(_) => false,
    }
}
