use crate::error::HelperError;
use guard_policy::{extract_basename, UiaProbeConfig};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum characters emitted in a single `UiaTextSample` frame.
pub const MAX_UIA_SAMPLE_CHARS: usize = 8192;

/// Sanitized text snippet extracted from an allowlisted foreground window via UI Automation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiaProbeResult {
    pub process_name: String,
    pub window_title: String,
    pub text: String,
}

/// Platform abstraction for bounded UI Automation text extraction.
pub trait UiaProbe: Send + Sync {
    fn probe_foreground(
        &self,
        skip_password_fields: bool,
        timeout_ms: u64,
    ) -> Result<Option<UiaProbeResult>, HelperError>;
}

/// Production UIA probe backed by Windows COM `IUIAutomation` on Windows.
#[derive(Default)]
pub struct NativeUiaProbe;

impl NativeUiaProbe {
    pub fn new() -> Self {
        Self
    }
}

impl UiaProbe for NativeUiaProbe {
    fn probe_foreground(
        &self,
        skip_password_fields: bool,
        timeout_ms: u64,
    ) -> Result<Option<UiaProbeResult>, HelperError> {
        #[cfg(target_os = "windows")]
        {
            crate::win_uia::probe_foreground_uia(skip_password_fields, timeout_ms)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (skip_password_fields, timeout_ms);
            tracing::debug!(
                "uia_unreadable: UI Automation foreground text probing is unavailable on this OS/session"
            );
            Ok(None)
        }
    }
}

/// Deterministic mock UIA probe for tests, tracking invocation count.
pub struct MockUiaProbe {
    next_result: Mutex<Option<UiaProbeResult>>,
    invocations: AtomicUsize,
    artificial_delay: Mutex<Duration>,
}

impl MockUiaProbe {
    pub fn new(initial: Option<UiaProbeResult>) -> Self {
        Self {
            next_result: Mutex::new(initial),
            invocations: AtomicUsize::new(0),
            artificial_delay: Mutex::new(Duration::ZERO),
        }
    }

    pub fn set_result(&self, next: Option<UiaProbeResult>) {
        if let Ok(mut g) = self.next_result.lock() {
            *g = next;
        }
    }

    pub fn set_delay(&self, delay: Duration) {
        if let Ok(mut g) = self.artificial_delay.lock() {
            *g = delay;
        }
    }

    pub fn invocations(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

impl UiaProbe for MockUiaProbe {
    fn probe_foreground(
        &self,
        _skip_password_fields: bool,
        _timeout_ms: u64,
    ) -> Result<Option<UiaProbeResult>, HelperError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let delay = self
            .artificial_delay
            .lock()
            .map(|g| *g)
            .unwrap_or(Duration::ZERO);
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        self.next_result
            .lock()
            .map(|g| g.clone())
            .map_err(|_| HelperError::Platform("mock uia mutex poisoned".to_string()))
    }
}

/// Policy-enforcing wrapper around `UiaProbe` guaranteeing:
/// 1. Never probes Administrator or unassigned sessions (`profile_id.is_none()`).
/// 2. Only probes when `config.enabled == true`.
/// 3. Strictly checks case-insensitive process basename against `config.allowlisted_processes`.
/// 4. Runs inside a bounded async timeout + blocking worker so UIA never stalls the helper.
/// 5. Truncates output to `MAX_UIA_SAMPLE_CHARS` and deduplicates identical samples within `dedupe_window`.
pub struct UiaProbeGuard {
    probe: Arc<dyn UiaProbe>,
    dedupe_window: Duration,
    last_sent: Option<(String, String, Instant)>,
}

impl UiaProbeGuard {
    pub fn new(probe: Arc<dyn UiaProbe>, dedupe_window: Duration) -> Self {
        Self {
            probe,
            dedupe_window,
            last_sent: None,
        }
    }

    /// Check whether `active_process_name` matches `config.allowlisted_processes`.
    pub fn is_process_allowlisted(config: &UiaProbeConfig, active_process_name: &str) -> bool {
        let base = extract_basename(active_process_name).to_ascii_lowercase();
        if base.is_empty() {
            return false;
        }
        config
            .allowlisted_processes
            .iter()
            .any(|allowed| extract_basename(allowed).to_ascii_lowercase() == base)
    }

    /// Poll the foreground window if all safety & policy preconditions pass.
    pub async fn poll_if_eligible(
        &mut self,
        config: Option<&UiaProbeConfig>,
        profile_id: Option<&str>,
        active_process_name: &str,
    ) -> Option<UiaProbeResult> {
        // Safety invariant: never inspect Administrator or unassigned user sessions.
        profile_id?;
        let cfg = config?;
        if !cfg.enabled {
            return None;
        }
        if !Self::is_process_allowlisted(cfg, active_process_name) {
            return None;
        }

        let probe = Arc::clone(&self.probe);
        let skip_passwords = cfg.skip_password_fields;
        let timeout_ms = cfg.timeout_ms.clamp(50, 5000);
        let active_proc_owned = extract_basename(active_process_name).to_string();

        let join_handle =
            tokio::task::spawn_blocking(move || probe.probe_foreground(skip_passwords, timeout_ms));

        let raw_result = match tokio::time::timeout(
            Duration::from_millis(timeout_ms.saturating_add(50)),
            join_handle,
        )
        .await
        {
            Ok(Ok(Ok(Some(res)))) => res,
            Ok(Ok(Ok(None))) => return None,
            Ok(Ok(Err(e))) => {
                tracing::debug!(error = %e, "UIA probe failed");
                return None;
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "UIA worker task panicked");
                return None;
            }
            Err(_) => {
                tracing::debug!(timeout_ms, "UIA probe timed out");
                return None;
            }
        };

        let cleaned = sanitize_uia_text(&raw_result.text, MAX_UIA_SAMPLE_CHARS);
        if cleaned.is_empty() {
            return None;
        }

        let proc_name = if raw_result.process_name.trim().is_empty() {
            active_proc_owned
        } else {
            extract_basename(&raw_result.process_name).to_string()
        };
        let proc_key = proc_name.to_ascii_lowercase();

        let now = Instant::now();
        if let Some((ref prev_proc, ref prev_text, prev_at)) = self.last_sent {
            if prev_proc == &proc_key
                && prev_text == &cleaned
                && now.duration_since(prev_at) < self.dedupe_window
            {
                return None;
            }
        }
        self.last_sent = Some((proc_key, cleaned.clone(), now));

        Some(UiaProbeResult {
            process_name: proc_name,
            window_title: raw_result.window_title,
            text: cleaned,
        })
    }
}

pub fn sanitize_uia_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= max_chars {
            break;
        }
        if ch.is_control() && !ch.is_whitespace() {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                count += 1;
                prev_ws = true;
            }
        } else {
            out.push(ch);
            count += 1;
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uia_config() -> UiaProbeConfig {
        UiaProbeConfig {
            enabled: true,
            allowlisted_processes: vec!["msedge.exe".to_string(), "Discord.exe".to_string()],
            poll_interval_secs: 5,
            skip_password_fields: true,
            timeout_ms: 250,
        }
    }

    #[tokio::test]
    async fn guard_skips_admin_disabled_and_non_allowlisted_processes_and_dedupes() {
        let probe = Arc::new(MockUiaProbe::new(Some(UiaProbeResult {
            process_name: "msedge.exe".to_string(),
            window_title: "Chat".to_string(),
            text: "hello   world\n\nline2".to_string(),
        })));
        let mut guard = UiaProbeGuard::new(Arc::clone(&probe) as Arc<dyn UiaProbe>, Duration::from_secs(30));
        let cfg = test_uia_config();

        // Admin/unassigned session (`profile_id = None`) is never probed.
        assert!(guard.poll_if_eligible(Some(&cfg), None, "msedge.exe").await.is_none());
        assert_eq!(probe.invocations(), 0);

        // Non-allowlisted process is never probed.
        assert!(guard
            .poll_if_eligible(Some(&cfg), Some("kid_younger"), "notepad.exe")
            .await
            .is_none());
        assert_eq!(probe.invocations(), 0);

        // Disabled config is never probed.
        let mut disabled = cfg.clone();
        disabled.enabled = false;
        assert!(guard
            .poll_if_eligible(Some(&disabled), Some("kid_younger"), "msedge.exe")
            .await
            .is_none());
        assert_eq!(probe.invocations(), 0);

        // Allowlisted process with kid profile succeeds once and normalizes whitespace.
        let first = guard
            .poll_if_eligible(Some(&cfg), Some("kid_younger"), "C:\\Program Files\\Edge\\MSEDGE.EXE")
            .await
            .expect("first allowlisted sample");
        assert_eq!(first.text, "hello world line2");
        assert_eq!(probe.invocations(), 1);

        // Identical sample within dedupe window is suppressed.
        assert!(guard
            .poll_if_eligible(Some(&cfg), Some("kid_younger"), "msedge.exe")
            .await
            .is_none());
        assert_eq!(probe.invocations(), 2);
    }

    #[tokio::test]
    async fn guard_enforces_timeout_without_blocking_caller() {
        let probe = Arc::new(MockUiaProbe::new(Some(UiaProbeResult {
            process_name: "msedge.exe".to_string(),
            window_title: "Slow".to_string(),
            text: "never returned in time".to_string(),
        })));
        probe.set_delay(Duration::from_millis(400));
        let mut guard = UiaProbeGuard::new(Arc::clone(&probe) as Arc<dyn UiaProbe>, Duration::from_secs(5));
        let mut cfg = test_uia_config();
        cfg.timeout_ms = 60;

        let res = guard
            .poll_if_eligible(Some(&cfg), Some("kid_younger"), "msedge.exe")
            .await;
        assert!(res.is_none());
    }
}
