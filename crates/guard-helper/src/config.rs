use crate::error::HelperError;
use guard_policy::DEFAULT_HELPER_PIPE_NAME;
use serde::{Deserialize, Serialize};

/// Runtime configuration for the user-session `guard-helper` companion.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperConfig {
    pub pipe_name: String,
    pub activity_poll_secs: u64,
    pub status_poll_secs: u64,
    pub reconnect_min_secs: u64,
    pub reconnect_max_secs: u64,
    pub snapshot_max_width: u32,
    pub snapshot_jpeg_quality: u8,
    pub snapshot_max_bytes: usize,
    pub uia_dedupe_window_secs: u64,
    pub enable_tray_ui: bool,
}

impl Default for HelperConfig {
    fn default() -> Self {
        Self {
            pipe_name: DEFAULT_HELPER_PIPE_NAME.to_string(),
            activity_poll_secs: 5,
            status_poll_secs: 15,
            reconnect_min_secs: 2,
            reconnect_max_secs: 30,
            snapshot_max_width: 1280,
            snapshot_jpeg_quality: 65,
            snapshot_max_bytes: 512 * 1024,
            uia_dedupe_window_secs: 30,
            enable_tray_ui: cfg!(windows),
        }
    }
}

impl HelperConfig {
    pub fn validate(&self) -> Result<(), HelperError> {
        if self.pipe_name.trim().is_empty() {
            return Err(HelperError::Config("pipe_name cannot be empty".to_string()));
        }
        if self.activity_poll_secs == 0 {
            return Err(HelperError::Config(
                "activity_poll_secs must be >= 1".to_string(),
            ));
        }
        if self.status_poll_secs == 0 {
            return Err(HelperError::Config(
                "status_poll_secs must be >= 1".to_string(),
            ));
        }
        if self.reconnect_min_secs == 0 || self.reconnect_max_secs < self.reconnect_min_secs {
            return Err(HelperError::Config(
                "reconnect backoff bounds must satisfy 1 <= min <= max".to_string(),
            ));
        }
        if self.snapshot_max_width < 320 || self.snapshot_max_width > 3840 {
            return Err(HelperError::Config(
                "snapshot_max_width must be between 320 and 3840".to_string(),
            ));
        }
        if !(20..=95).contains(&self.snapshot_jpeg_quality) {
            return Err(HelperError::Config(
                "snapshot_jpeg_quality must be between 20 and 95".to_string(),
            ));
        }
        if self.snapshot_max_bytes < 16 * 1024 || self.snapshot_max_bytes > 520 * 1024 {
            return Err(HelperError::Config(
                "snapshot_max_bytes must be between 16 KiB and 520 KiB".to_string(),
            ));
        }
        Ok(())
    }
}
