use crate::error::HelperError;
use crate::ui::{format_tray_tooltip, HelperStatusSnapshot, HelperUi, UiAction};
use guard_policy::Severity;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{GetStockObject, COLOR_BTNFACE, DEFAULT_GUI_FONT};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIF_ICON, NIF_INFO, NIF_MESSAGE,
    NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, GetWindowLongPtrW, GetWindowTextW, LoadIconW,
    MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW, SetForegroundWindow,
    SetWindowLongPtrW, ShowWindow, TrackPopupMenu, TranslateMessage, BS_DEFPUSHBUTTON,
    BS_PUSHBUTTON, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL, CW_USEDEFAULT,
    ES_AUTOHSCROLL, ES_NUMBER, GWLP_USERDATA, HICON, IDI_SHIELD, MB_ICONINFORMATION, MB_OK, MF_DISABLED,
    MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MSG, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WM_SETFONT, WNDCLASSW,
    WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_TOPMOST, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE,
};

const EM_SETLIMITTEXT: u32 = 0x00C5;

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_HELPER_DRAIN_COMMANDS: u32 = WM_APP + 2;

const IDM_PARENT_UNLOCK: usize = 1001;
const IDM_REFRESH_STATUS: usize = 1002;
const IDM_QUIT_ADMIN: usize = 1003;
const IDM_REQUEST_BONUS: usize = 1004;
const IDM_FLAG_WEIRD: usize = 1005;
const IDM_CHORE_BASE: usize = 2000;

const IDC_TOTP_EDIT: isize = 3001;
const IDC_DURATION_COMBO: isize = 3002;
const IDC_BTN_UNLOCK: isize = 3003;
const IDC_BTN_CANCEL: isize = 3004;

const DURATION_CHOICES: [u32; 3] = [15, 30, 60];

enum UiCommand {
    UpdateStatus(HelperStatusSnapshot),
    ShowToast {
        title: String,
        body: String,
        severity: Severity,
    },
    ShowTransparencyBanner {
        display_name: String,
    },
    ShowUnlockResult {
        granted: bool,
        message: String,
    },
    ShowChoreResult {
        granted: bool,
        reward_minutes: u32,
        message: String,
    },
    ShowRequestResult {
        ok: bool,
        message: String,
    },
    Shutdown,
}

struct SharedUiBridge {
    queue: Mutex<VecDeque<UiCommand>>,
    hwnd: Mutex<usize>,
    action_tx: mpsc::UnboundedSender<UiAction>,
}

/// Pure Win32 system-tray UI (`Shell_NotifyIconW`, dynamic Chore menu, balloon toasts,
/// transparency banner, and native Win32 offline TOTP unlock dialog).
pub struct Win32HelperUi {
    bridge: Arc<SharedUiBridge>,
    thread_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Win32HelperUi {
    /// Start the dedicated Win32 tray message-pump thread.
    pub fn start(action_tx: mpsc::UnboundedSender<UiAction>) -> Result<Self, HelperError> {
        let bridge = Arc::new(SharedUiBridge {
            queue: Mutex::new(VecDeque::new()),
            hwnd: Mutex::new(0),
            action_tx,
        });

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<usize, String>>();
        let thread_bridge = Arc::clone(&bridge);

        let handle = std::thread::Builder::new()
            .name("guard-helper-tray".to_string())
            .spawn(move || {
                run_win32_tray_loop(thread_bridge, ready_tx);
            })
            .map_err(|e| HelperError::Ui(format!("Failed to spawn Win32 tray thread: {}", e)))?;

        match ready_rx.recv() {
            Ok(Ok(hwnd_raw)) => {
                if let Ok(mut guard) = bridge.hwnd.lock() {
                    *guard = hwnd_raw;
                }
                Ok(Self {
                    bridge,
                    thread_handle: Mutex::new(Some(handle)),
                })
            }
            Ok(Err(msg)) => Err(HelperError::Ui(msg)),
            Err(_) => Err(HelperError::Ui(
                "Win32 tray thread exited before initialization".to_string(),
            )),
        }
    }

    fn post_command(&self, cmd: UiCommand) {
        if let Ok(mut q) = self.bridge.queue.lock() {
            q.push_back(cmd);
        }
        if let Ok(hwnd_guard) = self.bridge.hwnd.lock() {
            let raw = *hwnd_guard;
            if raw != 0 {
                unsafe {
                    PostMessageW(raw as HWND, WM_HELPER_DRAIN_COMMANDS, 0, 0);
                }
            }
        }
    }
}

impl Drop for Win32HelperUi {
    fn drop(&mut self) {
        self.post_command(UiCommand::Shutdown);
        if let Ok(mut guard) = self.thread_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl HelperUi for Win32HelperUi {
    fn update_status(&self, status: HelperStatusSnapshot) {
        self.post_command(UiCommand::UpdateStatus(status));
    }

    fn show_toast(&self, title: &str, body: &str, severity: Severity) {
        self.post_command(UiCommand::ShowToast {
            title: title.to_string(),
            body: body.to_string(),
            severity,
        });
    }

    fn show_transparency_banner(&self, display_name: &str) {
        self.post_command(UiCommand::ShowTransparencyBanner {
            display_name: display_name.to_string(),
        });
    }

    fn show_unlock_result(&self, granted: bool, message: &str) {
        self.post_command(UiCommand::ShowUnlockResult {
            granted,
            message: message.to_string(),
        });
    }

    fn show_chore_result(&self, granted: bool, reward_minutes: u32, message: &str) {
        self.post_command(UiCommand::ShowChoreResult {
            granted,
            reward_minutes,
            message: message.to_string(),
        });
    }

    fn show_request_result(&self, ok: bool, message: &str) {
        self.post_command(UiCommand::ShowRequestResult {
            ok,
            message: message.to_string(),
        });
    }
}

struct TrayWindowState {
    bridge: Arc<SharedUiBridge>,
    status: HelperStatusSnapshot,
    nid: NOTIFYICONDATAW,
    dialog_open: bool,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn copy_wide_truncated(dst: &mut [u16], text: &str) {
    dst.fill(0);
    let limit = dst.len().saturating_sub(1);
    for (slot, unit) in dst.iter_mut().take(limit).zip(OsStr::new(text).encode_wide()) {
        *slot = unit;
    }
}

unsafe fn load_app_icon(hinstance: HINSTANCE) -> HICON {
    let app_icon = LoadIconW(hinstance, 1usize as *const u16);
    if !app_icon.is_null() {
        app_icon
    } else {
        LoadIconW(null_mut(), IDI_SHIELD)
    }
}

fn run_win32_tray_loop(
    bridge: Arc<SharedUiBridge>,
    ready_tx: std::sync::mpsc::Sender<Result<usize, String>>,
) {
    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(null());
        let class_name = to_wide_null("TetherGuardHelperTrayClass");

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: load_app_icon(hinstance),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let window_title = to_wide_null("TetherGuard Helper");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            let _ = ready_tx.send(Err("CreateWindowExW failed for tray host window".to_string()));
            return;
        }

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = load_app_icon(hinstance);
        let initial_status = HelperStatusSnapshot::default();
        copy_wide_truncated(&mut nid.szTip, &format_tray_tooltip(&initial_status));

        if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
            DestroyWindow(hwnd);
            let _ = ready_tx.send(Err(
                "Shell_NotifyIconW(NIM_ADD) failed (no interactive desktop shell)".to_string(),
            ));
            return;
        }

        let state = Box::new(TrayWindowState {
            bridge: Arc::clone(&bridge),
            status: initial_status,
            nid,
            dialog_open: false,
        });
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);

        let _ = ready_tx.send(Ok(hwnd as usize));

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // Reclaim and drop state cleanly after message loop ends.
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowState;
        if !ptr.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let boxed = Box::from_raw(ptr);
            Shell_NotifyIconW(NIM_DELETE, &boxed.nid);
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowState;

    match msg {
        WM_HELPER_DRAIN_COMMANDS => {
            if let Some(state) = state_ptr.as_mut() {
                drain_ui_commands(hwnd, state);
            }
            0
        }
        WM_TRAY_CALLBACK => {
            let mouse_msg = (lparam as u32) & 0xFFFF;
            if mouse_msg == WM_RBUTTONUP || mouse_msg == WM_LBUTTONUP {
                if let Some(state) = state_ptr.as_mut() {
                    show_tray_context_menu(hwnd, state);
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam & 0xFFFF) as usize;
            if let Some(state) = state_ptr.as_mut() {
                handle_menu_command(hwnd, state, cmd_id);
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn drain_ui_commands(hwnd: HWND, state: &mut TrayWindowState) {
    let drained: Vec<UiCommand> = match state.bridge.queue.lock() {
        Ok(mut q) => q.drain(..).collect(),
        Err(_) => return,
    };

    for cmd in drained {
        match cmd {
            UiCommand::UpdateStatus(status) => {
                let tip = format_tray_tooltip(&status);
                state.status = status;
                state.nid.uFlags = NIF_TIP;
                copy_wide_truncated(&mut state.nid.szTip, &tip);
                Shell_NotifyIconW(NIM_MODIFY, &state.nid);
            }
            UiCommand::ShowToast {
                title,
                body,
                severity,
            } => {
                show_balloon_toast(state, &title, &body, severity);
            }
            UiCommand::ShowTransparencyBanner { display_name } => {
                let body = format!(
                    "Signed in as {}. This PC is protected by TetherGuard parental controls.",
                    display_name
                );
                show_balloon_toast(state, "TetherGuard Active", &body, Severity::Low);
            }
            UiCommand::ShowUnlockResult { granted, message } => {
                let title = if granted {
                    "Parent Unlock Granted"
                } else {
                    "Parent Unlock Denied"
                };
                let sev = if granted {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                show_balloon_toast(state, title, &message, sev);
            }
            UiCommand::ShowChoreResult {
                granted,
                reward_minutes,
                message,
            } => {
                let title = if granted {
                    format!("Chore Complete (+{}m)", reward_minutes)
                } else {
                    "Chore Not Awarded".to_string()
                };
                let sev = if granted {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                show_balloon_toast(state, &title, &message, sev);
            }
            UiCommand::ShowRequestResult { ok, message } => {
                let title = if ok {
                    "Request Sent to Parent"
                } else {
                    "Request Could Not Be Sent"
                };
                let sev = if ok { Severity::Low } else { Severity::Medium };
                show_balloon_toast(state, title, &message, sev);
            }
            UiCommand::Shutdown => {
                Shell_NotifyIconW(NIM_DELETE, &state.nid);
                DestroyWindow(hwnd);
                return;
            }
        }
    }
}

unsafe fn show_balloon_toast(
    state: &mut TrayWindowState,
    title: &str,
    body: &str,
    severity: Severity,
) {
    state.nid.uFlags = NIF_INFO;
    state.nid.dwInfoFlags = match severity {
        Severity::Low => NIIF_INFO,
        Severity::Medium => NIIF_WARNING,
        Severity::High | Severity::Critical => NIIF_ERROR,
    };
    copy_wide_truncated(&mut state.nid.szInfoTitle, title);
    copy_wide_truncated(&mut state.nid.szInfo, body);
    Shell_NotifyIconW(NIM_MODIFY, &state.nid);
}

unsafe fn show_tray_context_menu(hwnd: HWND, state: &TrayWindowState) {
    let hmenu = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }

    let header = to_wide_null(&format_tray_tooltip(&state.status));
    AppendMenuW(hmenu, MF_STRING | MF_DISABLED | MF_GRAYED, 0, header.as_ptr());
    AppendMenuW(hmenu, MF_SEPARATOR, 0, null());

    if !state.status.chores.is_empty() {
        let chores_menu = CreatePopupMenu();
        if !chores_menu.is_null() {
            for (idx, chore) in state.status.chores.iter().take(64).enumerate() {
                let label = to_wide_null(&format!(
                    "{} (+{} min)",
                    chore.label, chore.reward_minutes
                ));
                AppendMenuW(
                    chores_menu,
                    MF_STRING,
                    IDM_CHORE_BASE + idx,
                    label.as_ptr(),
                );
            }
            let chores_title = to_wide_null("Complete Chore");
            AppendMenuW(
                hmenu,
                MF_POPUP,
                chores_menu as usize,
                chores_title.as_ptr(),
            );
        }
    }

    if state.status.profile_id.is_some() {
        let bonus_label = to_wide_null("Request +30 Min");
        AppendMenuW(hmenu, MF_STRING, IDM_REQUEST_BONUS, bonus_label.as_ptr());

        let flag_label = to_wide_null("Flag Something Weird");
        AppendMenuW(hmenu, MF_STRING, IDM_FLAG_WEIRD, flag_label.as_ptr());

        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
    }

    let unlock_label = to_wide_null("Parent Unlock (Offline TOTP)...");
    AppendMenuW(hmenu, MF_STRING, IDM_PARENT_UNLOCK, unlock_label.as_ptr());

    let refresh_label = to_wide_null("Refresh Status");
    AppendMenuW(hmenu, MF_STRING, IDM_REFRESH_STATUS, refresh_label.as_ptr());

    // Only Administrator/exempt sessions get an Exit item in the tray menu.
    if state.status.profile_id.is_none() {
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        let quit_label = to_wide_null("Exit Helper (Admin)");
        AppendMenuW(hmenu, MF_STRING, IDM_QUIT_ADMIN, quit_label.as_ptr());
    }

    let mut pt: POINT = std::mem::zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        null(),
    );
    DestroyMenu(hmenu);
}

unsafe fn handle_menu_command(hwnd: HWND, state: &mut TrayWindowState, cmd_id: usize) {
    if cmd_id == IDM_REFRESH_STATUS {
        let _ = state.bridge.action_tx.send(UiAction::RefreshStatus);
        return;
    }
    if cmd_id == IDM_QUIT_ADMIN && state.status.profile_id.is_none() {
        let _ = state.bridge.action_tx.send(UiAction::Quit);
        return;
    }
    if cmd_id == IDM_REQUEST_BONUS && state.status.profile_id.is_some() {
        let _ = state
            .bridge
            .action_tx
            .send(UiAction::RequestBonusTime {
                minutes: 30,
                reason: "Requested from system tray".to_string(),
            });
        return;
    }
    if cmd_id == IDM_FLAG_WEIRD && state.status.profile_id.is_some() {
        let _ = state
            .bridge
            .action_tx
            .send(UiAction::FlagSomethingWeird {
                note: "Flagged from system tray".to_string(),
            });
        return;
    }
    if cmd_id == IDM_PARENT_UNLOCK {
        if !state.dialog_open {
            state.dialog_open = true;
            if let Some((code, duration_minutes)) = show_totp_unlock_dialog(hwnd) {
                let _ = state
                    .bridge
                    .action_tx
                    .send(UiAction::SubmitTotpUnlock {
                        code,
                        duration_minutes,
                    });
            }
            state.dialog_open = false;
        }
        return;
    }
    if cmd_id >= IDM_CHORE_BASE {
        let idx = cmd_id - IDM_CHORE_BASE;
        if let Some(chore) = state.status.chores.get(idx) {
            let _ = state.bridge.action_tx.send(UiAction::CompleteChore {
                chore_id: chore.id.clone(),
            });
        }
    }
}

struct TotpDialogState {
    edit_hwnd: HWND,
    combo_hwnd: HWND,
    result: Option<(String, u32)>,
    done: bool,
}

unsafe fn show_totp_unlock_dialog(owner: HWND) -> Option<(String, u32)> {
    let hinstance = GetModuleHandleW(null());
    let dlg_class = to_wide_null("TetherGuardTotpUnlockDialog");

    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(totp_dialog_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: load_app_icon(hinstance),
        hCursor: null_mut(),
        hbrBackground: (COLOR_BTNFACE + 1) as _,
        lpszMenuName: null(),
        lpszClassName: dlg_class.as_ptr(),
    };
    RegisterClassW(&wc);

    let title = to_wide_null("TetherGuard — Parent Unlock (Offline TOTP)");
    let dlg_hwnd = CreateWindowExW(
        WS_EX_TOPMOST,
        dlg_class.as_ptr(),
        title.as_ptr(),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        360,
        215,
        owner,
        null_mut(),
        hinstance,
        null(),
    );
    if dlg_hwnd.is_null() {
        return None;
    }

    let font = GetStockObject(DEFAULT_GUI_FONT);
    let static_cls = to_wide_null("STATIC");
    let edit_cls = to_wide_null("EDIT");
    let combo_cls = to_wide_null("COMBOBOX");
    let btn_cls = to_wide_null("BUTTON");

    let lbl1 = to_wide_null("6-Digit Parent TOTP Code:");
    let h_lbl1 = CreateWindowExW(
        0,
        static_cls.as_ptr(),
        lbl1.as_ptr(),
        WS_CHILD | WS_VISIBLE,
        16,
        16,
        310,
        20,
        dlg_hwnd,
        null_mut(),
        hinstance,
        null(),
    );
    SendMessageW(h_lbl1, WM_SETFONT, font as WPARAM, 1);

    let edit_hwnd = CreateWindowExW(
        0,
        edit_cls.as_ptr(),
        null(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_NUMBER as u32 | ES_AUTOHSCROLL as u32,
        16,
        38,
        310,
        26,
        dlg_hwnd,
        IDC_TOTP_EDIT as _,
        hinstance,
        null(),
    );
    SendMessageW(edit_hwnd, WM_SETFONT, font as WPARAM, 1);
    SendMessageW(edit_hwnd, EM_SETLIMITTEXT, 6, 0);

    let lbl2 = to_wide_null("Unlock Duration:");
    let h_lbl2 = CreateWindowExW(
        0,
        static_cls.as_ptr(),
        lbl2.as_ptr(),
        WS_CHILD | WS_VISIBLE,
        16,
        74,
        310,
        20,
        dlg_hwnd,
        null_mut(),
        hinstance,
        null(),
    );
    SendMessageW(h_lbl2, WM_SETFONT, font as WPARAM, 1);

    let combo_hwnd = CreateWindowExW(
        0,
        combo_cls.as_ptr(),
        null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
        16,
        96,
        310,
        120,
        dlg_hwnd,
        IDC_DURATION_COMBO as _,
        hinstance,
        null(),
    );
    SendMessageW(combo_hwnd, WM_SETFONT, font as WPARAM, 1);
    for mins in DURATION_CHOICES {
        let opt = to_wide_null(&format!("{} minutes", mins));
        SendMessageW(combo_hwnd, CB_ADDSTRING, 0, opt.as_ptr() as LPARAM);
    }
    SendMessageW(combo_hwnd, CB_SETCURSEL, 1, 0); // Default 30 minutes

    let ok_txt = to_wide_null("Unlock");
    let ok_btn = CreateWindowExW(
        0,
        btn_cls.as_ptr(),
        ok_txt.as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        146,
        136,
        85,
        28,
        dlg_hwnd,
        IDC_BTN_UNLOCK as _,
        hinstance,
        null(),
    );
    SendMessageW(ok_btn, WM_SETFONT, font as WPARAM, 1);

    let cancel_txt = to_wide_null("Cancel");
    let cancel_btn = CreateWindowExW(
        0,
        btn_cls.as_ptr(),
        cancel_txt.as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        241,
        136,
        85,
        28,
        dlg_hwnd,
        IDC_BTN_CANCEL as _,
        hinstance,
        null(),
    );
    SendMessageW(cancel_btn, WM_SETFONT, font as WPARAM, 1);

    let mut dlg_state = TotpDialogState {
        edit_hwnd,
        combo_hwnd,
        result: None,
        done: false,
    };
    SetWindowLongPtrW(dlg_hwnd, GWLP_USERDATA, &mut dlg_state as *mut _ as isize);

    EnableWindow(owner, 0);
    ShowWindow(dlg_hwnd, SW_SHOW);
    SetForegroundWindow(dlg_hwnd);

    let mut msg: MSG = std::mem::zeroed();
    while !dlg_state.done && GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    EnableWindow(owner, 1);
    SetWindowLongPtrW(dlg_hwnd, GWLP_USERDATA, 0);
    DestroyWindow(dlg_hwnd);
    dlg_state.result
}

unsafe extern "system" fn totp_dialog_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TotpDialogState;
    match msg {
        WM_COMMAND => {
            let ctl_id = (wparam & 0xFFFF) as isize;
            if let Some(st) = state_ptr.as_mut() {
                if ctl_id == IDC_BTN_UNLOCK {
                    let mut buf = [0u16; 32];
                    let len = GetWindowTextW(st.edit_hwnd, buf.as_mut_ptr(), buf.len() as i32);
                    let code = String::from_utf16_lossy(&buf[..len.max(0) as usize])
                        .trim()
                        .to_string();
                    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
                        let msg_w = to_wide_null("Please enter a valid 6-digit TOTP code.");
                        let title_w = to_wide_null("Invalid TOTP Code");
                        MessageBoxW(hwnd, msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONINFORMATION);
                        return 0;
                    }
                    let sel = SendMessageW(st.combo_hwnd, CB_GETCURSEL, 0, 0);
                    let duration = DURATION_CHOICES
                        .get(sel.max(0) as usize)
                        .copied()
                        .unwrap_or(30);
                    st.result = Some((code, duration));
                    st.done = true;
                    return 0;
                } else if ctl_id == IDC_BTN_CANCEL {
                    st.result = None;
                    st.done = true;
                    return 0;
                }
            }
            0
        }
        WM_CLOSE => {
            if let Some(st) = state_ptr.as_mut() {
                st.result = None;
                st.done = true;
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
