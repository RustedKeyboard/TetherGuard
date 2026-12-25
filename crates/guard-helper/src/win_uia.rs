use crate::error::HelperError;
use crate::uia_probe::{UiaProbeResult, MAX_UIA_SAMPLE_CHARS};
use crate::win_observer::query_foreground_window;
use std::collections::VecDeque;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationTextPattern,
    IUIAutomationValuePattern, TreeScope_Children, UIA_TextPatternId, UIA_ValuePatternId,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

/// Hard tree traversal bounds so UIA probing stays fast and low-CPU even on deep DOM trees.
const MAX_UIA_DEPTH: usize = 6;
const MAX_UIA_NODES: usize = 64;

struct MtaComGuard {
    should_uninit: bool,
}

impl MtaComGuard {
    fn new() -> Self {
        let hr = unsafe { CoInitializeEx(Some(null_mut()), COINIT_MULTITHREADED) };
        Self {
            should_uninit: hr.is_ok(),
        }
    }
}

impl Drop for MtaComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

/// Bounded Windows UI Automation text probe for the current foreground window.
///
/// Always executes inside an MTA COM scope, skips password controls when `skip_password_fields`
/// is enabled, and stops immediately when `timeout_ms`, `MAX_UIA_DEPTH`, or `MAX_UIA_NODES` is hit.
pub fn probe_foreground_uia(
    skip_password_fields: bool,
    timeout_ms: u64,
) -> Result<Option<UiaProbeResult>, HelperError> {
    let raw_hwnd = unsafe { GetForegroundWindow() };
    if raw_hwnd.is_null() {
        return Ok(None);
    }

    let fg = query_foreground_window();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(50, 5000));
    let _com = MtaComGuard::new();

    let extracted = unsafe {
        extract_window_text(
            HWND(raw_hwnd as *mut _),
            skip_password_fields,
            deadline,
        )
    }
    .map_err(|e| HelperError::Platform(format!("UIA query failed: {}", e)))?;

    if extracted.trim().is_empty() {
        return Ok(None);
    }

    Ok(Some(UiaProbeResult {
        process_name: fg.process_name,
        window_title: fg.window_title,
        text: extracted,
    }))
}

unsafe fn extract_window_text(
    hwnd: HWND,
    skip_password_fields: bool,
    deadline: Instant,
) -> windows::core::Result<String> {
    let automation: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_ALL)?;
    let root: IUIAutomationElement = automation.ElementFromHandle(hwnd)?;
    let true_cond = automation.CreateTrueCondition()?;

    let mut collected = String::with_capacity(1024);
    let mut queue: VecDeque<(IUIAutomationElement, usize)> = VecDeque::new();
    queue.push_back((root, 0));

    let mut visited = 0usize;
    while let Some((elem, depth)) = queue.pop_front() {
        if visited >= MAX_UIA_NODES
            || Instant::now() >= deadline
            || collected.len() >= MAX_UIA_SAMPLE_CHARS
        {
            break;
        }
        visited += 1;

        // Safety & Privacy invariant: skip password fields completely (and never descend into them).
        if skip_password_fields {
            if let Ok(is_pw) = elem.CurrentIsPassword() {
                if is_pw.as_bool() {
                    continue;
                }
            }
        }

        // 1. Visible element name.
        if let Ok(name) = elem.CurrentName() {
            append_snippet(&mut collected, &name.to_string());
        }

        // 2. ValuePattern (edit boxes, address bar, chat composer).
        if collected.len() < MAX_UIA_SAMPLE_CHARS {
            if let Ok(val_pat) =
                elem.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
            {
                if let Ok(val) = val_pat.CurrentValue() {
                    append_snippet(&mut collected, &val.to_string());
                }
            }
        }

        // 3. TextPattern (document body, rich chat logs).
        if collected.len() < MAX_UIA_SAMPLE_CHARS {
            if let Ok(txt_pat) =
                elem.GetCurrentPatternAs::<IUIAutomationTextPattern>(UIA_TextPatternId)
            {
                if let Ok(doc_range) = txt_pat.DocumentRange() {
                    if let Ok(doc_text) = doc_range.GetText(1024) {
                        append_snippet(&mut collected, &doc_text.to_string());
                    }
                }
            }
        }

        if depth < MAX_UIA_DEPTH && Instant::now() < deadline && visited < MAX_UIA_NODES {
            if let Ok(children) = elem.FindAll(TreeScope_Children, &true_cond) {
                if let Ok(count) = children.Length() {
                    let take = (count.max(0) as usize).min(MAX_UIA_NODES.saturating_sub(visited));
                    for idx in 0..take {
                        if Instant::now() >= deadline {
                            break;
                        }
                        if let Ok(child) = children.GetElement(idx as i32) {
                            queue.push_back((child, depth + 1));
                        }
                    }
                }
            }
        }
    }

    Ok(collected)
}

fn append_snippet(dst: &mut String, snippet: &str) {
    let trimmed = snippet.trim();
    if trimmed.is_empty() || dst.len() >= MAX_UIA_SAMPLE_CHARS {
        return;
    }
    if !dst.is_empty() {
        dst.push('\n');
    }
    let remaining = MAX_UIA_SAMPLE_CHARS.saturating_sub(dst.len());
    for ch in trimmed.chars().take(remaining) {
        dst.push(ch);
    }
}
