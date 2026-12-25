use guard_policy::{ChoreDefinition, Severity};
use std::sync::Mutex;

/// Snapshot of the current user's policy/time status rendered in the tray icon and menus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperStatusSnapshot {
    pub profile_id: Option<String>,
    pub display_name: String,
    pub remaining_minutes: u32,
    pub curfew_active: bool,
    pub homework_mode_active: bool,
    pub trust_mode: bool,
    pub chores: Vec<ChoreDefinition>,
}

impl Default for HelperStatusSnapshot {
    fn default() -> Self {
        Self {
            profile_id: None,
            display_name: "Connecting to TetherGuard...".to_string(),
            remaining_minutes: u32::MAX,
            curfew_active: false,
            homework_mode_active: false,
            trust_mode: false,
            chores: Vec::new(),
        }
    }
}

/// Interactive user actions emitted by the system tray UI or CLI back to `HelperRuntime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiAction {
    SubmitTotpUnlock {
        code: String,
        duration_minutes: u32,
    },
    CompleteChore {
        chore_id: String,
    },
    RequestBonusTime {
        minutes: u32,
        reason: String,
    },
    FlagSomethingWeird {
        note: String,
    },
    RefreshStatus,
    Quit,
}

/// Platform abstraction for kid-facing desktop UI (tray icon, toasts, banner, dialogs).
pub trait HelperUi: Send + Sync {
    fn update_status(&self, status: HelperStatusSnapshot);
    fn show_toast(&self, title: &str, body: &str, severity: Severity);
    fn show_transparency_banner(&self, display_name: &str);
    fn show_unlock_result(&self, granted: bool, message: &str);
    fn show_chore_result(&self, granted: bool, reward_minutes: u32, message: &str);
    fn show_request_result(&self, ok: bool, message: &str);
}

/// Format a concise status line suitable for the Windows tray tooltip (`<= 127` UTF-16 chars).
pub fn format_tray_tooltip(status: &HelperStatusSnapshot) -> String {
    if status.profile_id.is_none() {
        return format!("TetherGuard — {}", status.display_name);
    }
    let mut flags = Vec::new();
    if status.curfew_active {
        flags.push("Curfew");
    }
    if status.homework_mode_active {
        flags.push("Homework");
    }
    if status.trust_mode {
        flags.push("Trust Mode");
    }
    let time_part = if status.remaining_minutes == u32::MAX {
        "Unlimited".to_string()
    } else if status.remaining_minutes >= 60 {
        format!(
            "{}h {}m left",
            status.remaining_minutes / 60,
            status.remaining_minutes % 60
        )
    } else {
        format!("{}m left", status.remaining_minutes)
    };

    if flags.is_empty() {
        format!("TetherGuard — {}: {}", status.display_name, time_part)
    } else {
        format!(
            "TetherGuard — {}: {} [{}]",
            status.display_name,
            time_part,
            flags.join(", ")
        )
    }
}

/// Headless/logging UI backend used when `--no-tray` is set or on non-Windows platforms.
#[derive(Default)]
pub struct HeadlessHelperUi;

impl HeadlessHelperUi {
    pub fn new() -> Self {
        Self
    }
}

impl HelperUi for HeadlessHelperUi {
    fn update_status(&self, status: HelperStatusSnapshot) {
        tracing::info!(
            tooltip = %format_tray_tooltip(&status),
            chores = status.chores.len(),
            "Helper status updated"
        );
    }

    fn show_toast(&self, title: &str, body: &str, severity: Severity) {
        tracing::info!(?severity, title, body, "Helper toast notification");
        #[cfg(target_os = "linux")]
        {
            let urgency = match severity {
                Severity::Critical | Severity::High => "critical",
                _ => "normal",
            };
            let _ = std::process::Command::new("notify-send")
                .arg("-u")
                .arg(urgency)
                .arg(title)
                .arg(body)
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let script = format!("display notification \"{}\" with title \"{}\"", body.replace('"', "\\\""), title.replace('"', "\\\""));
            let _ = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status();
        }
    }

    fn show_transparency_banner(&self, display_name: &str) {
        tracing::info!(
            display_name,
            "Transparency banner: This PC is protected by TetherGuard parental controls."
        );
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("notify-send")
                .arg("TetherGuard")
                .arg(format!("This PC is protected by TetherGuard parental controls for {}.", display_name))
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let body = format!("This Mac is protected by TetherGuard parental controls for {}.", display_name);
            let script = format!("display notification \"{}\" with title \"TetherGuard\"", body.replace('"', "\\\""));
            let _ = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status();
        }
    }

    fn show_unlock_result(&self, granted: bool, message: &str) {
        tracing::info!(granted, message, "Offline parent unlock result");
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("zenity")
                .arg(if granted { "--info" } else { "--error" })
                .arg("--text")
                .arg(message)
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let icon = if granted { "note" } else { "stop" };
            let script = format!("display dialog \"{}\" buttons {{\"OK\"}} default button \"OK\" with icon {}", message.replace('"', "\\\""), icon);
            let _ = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status();
        }
    }

    fn show_chore_result(&self, granted: bool, reward_minutes: u32, message: &str) {
        tracing::info!(granted, reward_minutes, message, "Chore completion result");
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("notify-send")
                .arg("Chore Result")
                .arg(message)
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let script = format!("display notification \"{}\" with title \"Chore Result\"", message.replace('"', "\\\""));
            let _ = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status();
        }
    }

    fn show_request_result(&self, ok: bool, message: &str) {
        tracing::info!(ok, message, "Kid helper request result");
        #[cfg(target_os = "linux")]
        {
            let title = if ok {
                "TetherGuard Request Sent"
            } else {
                "TetherGuard Request Failed"
            };
            let _ = std::process::Command::new("notify-send")
                .arg(title)
                .arg(message)
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let title = if ok {
                "TetherGuard Request Sent"
            } else {
                "TetherGuard Request Failed"
            };
            let script = format!(
                "display notification \"{}\" with title \"{}\"",
                message.replace('"', "\\\""),
                title
            );
            let _ = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status();
        }
    }
}

/// Recorded UI event state for deterministic integration tests.
#[derive(Clone, Debug, Default)]
pub struct RecordedUiState {
    pub statuses: Vec<HelperStatusSnapshot>,
    pub toasts: Vec<(String, String, Severity)>,
    pub transparency_banners: Vec<String>,
    pub unlock_results: Vec<(bool, String)>,
    pub chore_results: Vec<(bool, u32, String)>,
    pub request_results: Vec<(bool, String)>,
}

/// Deterministic mock UI recording all status updates, banners, toasts, and dialog outcomes.
#[derive(Default)]
pub struct MockHelperUi {
    pub state: Mutex<RecordedUiState>,
}

impl MockHelperUi {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> RecordedUiState {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl HelperUi for MockHelperUi {
    fn update_status(&self, status: HelperStatusSnapshot) {
        if let Ok(mut g) = self.state.lock() {
            g.statuses.push(status);
        }
    }

    fn show_toast(&self, title: &str, body: &str, severity: Severity) {
        if let Ok(mut g) = self.state.lock() {
            g.toasts
                .push((title.to_string(), body.to_string(), severity));
        }
    }

    fn show_transparency_banner(&self, display_name: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.transparency_banners.push(display_name.to_string());
        }
    }

    fn show_unlock_result(&self, granted: bool, message: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.unlock_results.push((granted, message.to_string()));
        }
    }

    fn show_chore_result(&self, granted: bool, reward_minutes: u32, message: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.chore_results
                .push((granted, reward_minutes, message.to_string()));
        }
    }

    fn show_request_result(&self, ok: bool, message: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.request_results.push((ok, message.to_string()));
        }
    }
}
