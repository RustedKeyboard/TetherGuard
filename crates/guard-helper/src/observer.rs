use crate::error::HelperError;
use std::sync::Mutex;

/// Raw foreground window metadata captured from the active user desktop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForegroundSnapshot {
    pub window_title: String,
    pub process_name: String,
    pub pid: u32,
}

/// Complete user-session activity sample reported to `guard-agent`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActivitySample {
    pub active_window_title: String,
    pub active_process_name: String,
    pub idle_secs: u64,
    pub audio_playing: bool,
}

/// Platform abstraction for inspecting active foreground window, idle time, and audio playback.
pub trait DesktopObserver: Send + Sync {
    fn sample(&self) -> Result<ActivitySample, HelperError>;
}

/// Production desktop observer backed by Win32 + WASAPI on Windows.
#[derive(Default)]
pub struct NativeDesktopObserver;

impl NativeDesktopObserver {
    pub fn new() -> Self {
        Self
    }
}

impl DesktopObserver for NativeDesktopObserver {
    fn sample(&self) -> Result<ActivitySample, HelperError> {
        #[cfg(target_os = "windows")]
        {
            crate::win_observer::sample_windows_activity()
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_observer::sample_linux_activity()
        }
        #[cfg(target_os = "macos")]
        {
            let mut sample = ActivitySample::default();
            
            if let Ok(out) = std::process::Command::new("osascript")
                .args(["-e", "tell application \"System Events\" to get name of first application process whose frontmost is true"])
                .output() 
            {
                let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !name.is_empty() {
                    sample.active_process_name = name.clone();
                    sample.active_window_title = name;
                }
            }
            
            if let Ok(out) = std::process::Command::new("ioreg")
                .args(["-c", "IOHIDSystem"])
                .output() 
            {
                let s = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = s.lines().find(|l| l.contains("\"HIDIdleTime\" =")) {
                    if let Some(ns_str) = line.split('=').nth(1) {
                        if let Ok(ns) = ns_str.trim().parse::<u64>() {
                            sample.idle_secs = ns / 1_000_000_000;
                        }
                    }
                }
            }
            
            Ok(sample)
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            Ok(ActivitySample::default())
        }
    }
}

/// Deterministic mock observer for integration and unit tests.
pub struct MockDesktopObserver {
    sample: Mutex<ActivitySample>,
}

impl MockDesktopObserver {
    pub fn new(initial: ActivitySample) -> Self {
        Self {
            sample: Mutex::new(initial),
        }
    }

    pub fn set_sample(&self, next: ActivitySample) {
        if let Ok(mut guard) = self.sample.lock() {
            *guard = next;
        }
    }
}

impl DesktopObserver for MockDesktopObserver {
    fn sample(&self) -> Result<ActivitySample, HelperError> {
        self.sample
            .lock()
            .map(|g| g.clone())
            .map_err(|_| HelperError::Platform("mock observer mutex poisoned".to_string()))
    }
}
