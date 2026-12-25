#[cfg(feature = "desktop")]
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use tether_core::{MonitorInfo, RemoteInput};
#[cfg(feature = "desktop")]
use tether_core::MouseButtonKind;
use std::sync::{Arc, Mutex};
#[cfg(feature = "desktop")]
use std::sync::mpsc;
#[cfg(feature = "desktop")]
use std::thread;

#[cfg(feature = "desktop")]
pub struct InputInjector {
    tx: mpsc::SyncSender<RemoteInput>,
}

#[cfg(not(feature = "desktop"))]
pub struct InputInjector;

#[cfg(not(feature = "desktop"))]
impl InputInjector {
    pub fn spawn(_active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>) -> Self {
        Self
    }

    pub fn inject(&self, _event: RemoteInput) {}
}

#[cfg(feature = "desktop")]
impl InputInjector {
    pub fn spawn(active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<RemoteInput>(256);
        thread::spawn(move || {
            #[cfg(target_os = "linux")]
            {
                let has_display = std::env::var_os("DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
                    || std::env::var_os("WAYLAND_DISPLAY")
                        .map(|v| !v.is_empty())
                        .unwrap_or(false);
                if !has_display {
                    eprintln!("Input injector skipped: no DISPLAY or WAYLAND_DISPLAY session");
                    return;
                }
            }
            let mut enigo = match Enigo::new(&Settings::default()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Input injector init failed: {}", e);
                    return;
                }
            };
            while let Ok(event) = rx.recv() {
                #[cfg(windows)]
                crate::win_service::sync_thread_to_input_desktop();
                let bounds = active_monitor_bounds
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                apply_input(&mut enigo, event, bounds.as_ref());
            }
        });
        Self { tx }
    }

    pub fn inject(&self, event: RemoteInput) {
        let _ = self.tx.try_send(event);
    }
}

#[cfg(feature = "desktop")]
fn map_coords(nx: f64, ny: f64, bounds: Option<&MonitorInfo>) -> (i32, i32) {
    let cx = nx.clamp(0.0, 1.0);
    let cy = ny.clamp(0.0, 1.0);
    if let Some(m) = bounds {
        let abs_x = m.x + ((cx * (m.width.saturating_sub(1)) as f64).round() as i32);
        let abs_y = m.y + ((cy * (m.height.saturating_sub(1)) as f64).round() as i32);
        (abs_x, abs_y)
    } else {
        ((cx * 1919.0).round() as i32, (cy * 1079.0).round() as i32)
    }
}

#[cfg(feature = "desktop")]
fn map_button(b: MouseButtonKind) -> Button {
    match b {
        MouseButtonKind::Left => Button::Left,
        MouseButtonKind::Right => Button::Right,
        MouseButtonKind::Middle => Button::Middle,
    }
}

#[cfg(feature = "desktop")]
fn apply_input(enigo: &mut Enigo, event: RemoteInput, bounds: Option<&MonitorInfo>) {
    match event {
        RemoteInput::MouseMove { nx, ny } => {
            let (x, y) = map_coords(nx, ny, bounds);
            let _ = enigo.move_mouse(x, y, Coordinate::Abs);
        }
        RemoteInput::MouseDown { nx, ny, button } => {
            let (x, y) = map_coords(nx, ny, bounds);
            let _ = enigo.move_mouse(x, y, Coordinate::Abs);
            let _ = enigo.button(map_button(button), Direction::Press);
        }
        RemoteInput::MouseUp { nx, ny, button } => {
            let (x, y) = map_coords(nx, ny, bounds);
            let _ = enigo.move_mouse(x, y, Coordinate::Abs);
            let _ = enigo.button(map_button(button), Direction::Release);
        }
        RemoteInput::MouseWheel { dx, dy } => {
            if dy != 0 {
                let _ = enigo.scroll(dy.clamp(-10, 10), Axis::Vertical);
            }
            if dx != 0 {
                let _ = enigo.scroll(dx.clamp(-10, 10), Axis::Horizontal);
            }
        }
        RemoteInput::KeyDown { code, key } => match map_dom_key(&code, &key) {
            Some(MappedDomKey::Key(k)) => {
                let _ = enigo.key(k, Direction::Press);
            }
            Some(MappedDomKey::TextFallback(ch)) => {
                let mut buf = [0u8; 4];
                let _ = enigo.text(ch.encode_utf8(&mut buf));
            }
            None => {}
        },
        RemoteInput::KeyUp { code, key } => {
            if let Some(MappedDomKey::Key(k)) = map_dom_key(&code, &key) {
                let _ = enigo.key(k, Direction::Release);
            }
        }
        RemoteInput::Text { text } => {
            if !text.is_empty() && text.len() <= 256 {
                let _ = enigo.text(&text);
            }
        }
        RemoteInput::Shortcut { name } => match name.as_str() {
            "win" => {
                let _ = enigo.key(Key::Meta, Direction::Click);
            }
            "esc" => {
                let _ = enigo.key(Key::Escape, Direction::Click);
            }
            "alt_tab" => {
                let _ = enigo.key(Key::Alt, Direction::Press);
                let _ = enigo.key(Key::Tab, Direction::Click);
                let _ = enigo.key(Key::Alt, Direction::Release);
            }
            "ctrl_shift_esc" => {
                let _ = enigo.key(Key::Control, Direction::Press);
                let _ = enigo.key(Key::Shift, Direction::Press);
                let _ = enigo.key(Key::Escape, Direction::Click);
                let _ = enigo.key(Key::Shift, Direction::Release);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            "ctrl_c" => {
                let _ = enigo.key(Key::Control, Direction::Press);
                #[cfg(target_os = "windows")]
                let _ = enigo.key(Key::C, Direction::Click);
                #[cfg(not(target_os = "windows"))]
                let _ = enigo.key(Key::Unicode('c'), Direction::Click);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            "ctrl_v" => {
                let _ = enigo.key(Key::Control, Direction::Press);
                #[cfg(target_os = "windows")]
                let _ = enigo.key(Key::V, Direction::Click);
                #[cfg(not(target_os = "windows"))]
                let _ = enigo.key(Key::Unicode('v'), Direction::Click);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            "alt_f4" => {
                let _ = enigo.key(Key::Alt, Direction::Press);
                let _ = enigo.key(Key::F4, Direction::Click);
                let _ = enigo.key(Key::Alt, Direction::Release);
            }
            "print_screen" => {
                #[cfg(windows)]
                {
                    let _ = enigo.key(Key::PrintScr, Direction::Click);
                }
                #[cfg(target_os = "linux")]
                {
                    let _ = enigo.key(Key::PrintScr, Direction::Click);
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = enigo.key(Key::Meta, Direction::Press);
                    let _ = enigo.key(Key::Shift, Direction::Press);
                    let _ = enigo.key(Key::Unicode('3'), Direction::Click);
                    let _ = enigo.key(Key::Shift, Direction::Release);
                    let _ = enigo.key(Key::Meta, Direction::Release);
                }
            }
            "win_d" => {
                let _ = enigo.key(Key::Meta, Direction::Press);
                #[cfg(target_os = "windows")]
                let _ = enigo.key(Key::D, Direction::Click);
                #[cfg(not(target_os = "windows"))]
                let _ = enigo.key(Key::Unicode('d'), Direction::Click);
                let _ = enigo.key(Key::Meta, Direction::Release);
            }
            "win_r" => {
                let _ = enigo.key(Key::Meta, Direction::Press);
                #[cfg(target_os = "windows")]
                let _ = enigo.key(Key::R, Direction::Click);
                #[cfg(not(target_os = "windows"))]
                let _ = enigo.key(Key::Unicode('r'), Direction::Click);
                let _ = enigo.key(Key::Meta, Direction::Release);
            }
            _ => {}
        },
    }
}

#[cfg(feature = "desktop")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappedDomKey {
    /// Physical or control OS key that supports distinct press and release events.
    Key(Key),
    /// Direct Unicode text fallback for characters without a standard physical DOM key code
    /// (e.g., IME/virtual keyboard symbols). Injected on KeyDown via `enigo.text(...)` to avoid
    /// `enigo`'s Windows `VkKeyScanExW` shift-byte bug on shifted Unicode characters.
    TextFallback(char),
}

#[cfg(feature = "desktop")]
fn map_dom_key(code: &str, key: &str) -> Option<MappedDomKey> {
    let mapped = match code {
        "Enter" | "NumpadEnter" => Key::Return,
        "Tab" => Key::Tab,
        "Space" => Key::Space,
        "Backspace" => Key::Backspace,
        "Escape" => Key::Escape,
        "Delete" => Key::Delete,
        #[cfg(not(target_os = "macos"))]
        "Insert" => Key::Insert,
        "Home" => Key::Home,
        "End" => Key::End,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "ArrowUp" => Key::UpArrow,
        "ArrowDown" => Key::DownArrow,
        "ArrowLeft" => Key::LeftArrow,
        "ArrowRight" => Key::RightArrow,
        "ShiftLeft" => Key::LShift,
        "ShiftRight" => Key::RShift,
        "ControlLeft" => Key::LControl,
        "ControlRight" => Key::RControl,
        #[cfg(target_os = "windows")]
        "AltLeft" => Key::LMenu,
        #[cfg(target_os = "windows")]
        "AltRight" => Key::RMenu,
        #[cfg(target_os = "macos")]
        "AltLeft" => Key::Option,
        #[cfg(target_os = "macos")]
        "AltRight" => Key::ROption,
        #[cfg(all(unix, not(target_os = "macos")))]
        "AltLeft" | "AltRight" => Key::Alt,
        #[cfg(target_os = "windows")]
        "MetaLeft" => Key::LWin,
        #[cfg(target_os = "windows")]
        "MetaRight" => Key::RWin,
        #[cfg(target_os = "macos")]
        "MetaLeft" => Key::Meta,
        #[cfg(target_os = "macos")]
        "MetaRight" => Key::RCommand,
        #[cfg(all(unix, not(target_os = "macos")))]
        "MetaLeft" | "MetaRight" => Key::Meta,
        "CapsLock" => Key::CapsLock,
        #[cfg(not(target_os = "macos"))]
        "NumLock" => Key::Numlock,
        #[cfg(target_os = "windows")]
        "ScrollLock" => Key::Scroll,
        #[cfg(all(unix, not(target_os = "macos")))]
        "ScrollLock" => Key::ScrollLock,
        #[cfg(not(target_os = "macos"))]
        "Pause" => Key::Pause,
        #[cfg(not(target_os = "macos"))]
        "PrintScreen" => Key::PrintScr,
        #[cfg(target_os = "windows")]
        "ContextMenu" => Key::Apps,
        "F1" => Key::F1,
        "F2" => Key::F2,
        "F3" => Key::F3,
        "F4" => Key::F4,
        "F5" => Key::F5,
        "F6" => Key::F6,
        "F7" => Key::F7,
        "F8" => Key::F8,
        "F9" => Key::F9,
        "F10" => Key::F10,
        "F11" => Key::F11,
        "F12" => Key::F12,
        "Numpad0" => Key::Numpad0,
        "Numpad1" => Key::Numpad1,
        "Numpad2" => Key::Numpad2,
        "Numpad3" => Key::Numpad3,
        "Numpad4" => Key::Numpad4,
        "Numpad5" => Key::Numpad5,
        "Numpad6" => Key::Numpad6,
        "Numpad7" => Key::Numpad7,
        "Numpad8" => Key::Numpad8,
        "Numpad9" => Key::Numpad9,
        "NumpadAdd" => Key::Add,
        "NumpadSubtract" => Key::Subtract,
        "NumpadMultiply" => Key::Multiply,
        "NumpadDivide" => Key::Divide,
        "NumpadDecimal" => Key::Decimal,

        // Physical alphanumeric & punctuation keys: map by DOM physical `code` rather than
        // shifted `e.key` so combos like Shift+2 -> `@`, Shift+A -> `A`, Ctrl+Shift+C, etc.
        // inject the real physical VK/scancode while the modifier is held down, and so KeyUp
        // always matches KeyDown even if Shift is released early.
        #[cfg(target_os = "windows")]
        "Digit0" => Key::Num0,
        #[cfg(target_os = "windows")]
        "Digit1" => Key::Num1,
        #[cfg(target_os = "windows")]
        "Digit2" => Key::Num2,
        #[cfg(target_os = "windows")]
        "Digit3" => Key::Num3,
        #[cfg(target_os = "windows")]
        "Digit4" => Key::Num4,
        #[cfg(target_os = "windows")]
        "Digit5" => Key::Num5,
        #[cfg(target_os = "windows")]
        "Digit6" => Key::Num6,
        #[cfg(target_os = "windows")]
        "Digit7" => Key::Num7,
        #[cfg(target_os = "windows")]
        "Digit8" => Key::Num8,
        #[cfg(target_os = "windows")]
        "Digit9" => Key::Num9,
        #[cfg(target_os = "windows")]
        "KeyA" => Key::A,
        #[cfg(target_os = "windows")]
        "KeyB" => Key::B,
        #[cfg(target_os = "windows")]
        "KeyC" => Key::C,
        #[cfg(target_os = "windows")]
        "KeyD" => Key::D,
        #[cfg(target_os = "windows")]
        "KeyE" => Key::E,
        #[cfg(target_os = "windows")]
        "KeyF" => Key::F,
        #[cfg(target_os = "windows")]
        "KeyG" => Key::G,
        #[cfg(target_os = "windows")]
        "KeyH" => Key::H,
        #[cfg(target_os = "windows")]
        "KeyI" => Key::I,
        #[cfg(target_os = "windows")]
        "KeyJ" => Key::J,
        #[cfg(target_os = "windows")]
        "KeyK" => Key::K,
        #[cfg(target_os = "windows")]
        "KeyL" => Key::L,
        #[cfg(target_os = "windows")]
        "KeyM" => Key::M,
        #[cfg(target_os = "windows")]
        "KeyN" => Key::N,
        #[cfg(target_os = "windows")]
        "KeyO" => Key::O,
        #[cfg(target_os = "windows")]
        "KeyP" => Key::P,
        #[cfg(target_os = "windows")]
        "KeyQ" => Key::Q,
        #[cfg(target_os = "windows")]
        "KeyR" => Key::R,
        #[cfg(target_os = "windows")]
        "KeyS" => Key::S,
        #[cfg(target_os = "windows")]
        "KeyT" => Key::T,
        #[cfg(target_os = "windows")]
        "KeyU" => Key::U,
        #[cfg(target_os = "windows")]
        "KeyV" => Key::V,
        #[cfg(target_os = "windows")]
        "KeyW" => Key::W,
        #[cfg(target_os = "windows")]
        "KeyX" => Key::X,
        #[cfg(target_os = "windows")]
        "KeyY" => Key::Y,
        #[cfg(target_os = "windows")]
        "KeyZ" => Key::Z,
        #[cfg(target_os = "windows")]
        "Minus" => Key::OEMMinus,
        #[cfg(target_os = "windows")]
        "Equal" => Key::OEMPlus,
        #[cfg(target_os = "windows")]
        "BracketLeft" => Key::OEM4,
        #[cfg(target_os = "windows")]
        "BracketRight" => Key::OEM6,
        #[cfg(target_os = "windows")]
        "Backslash" => Key::OEM5,
        #[cfg(target_os = "windows")]
        "Semicolon" => Key::OEM1,
        #[cfg(target_os = "windows")]
        "Quote" => Key::OEM7,
        #[cfg(target_os = "windows")]
        "Backquote" => Key::OEM3,
        #[cfg(target_os = "windows")]
        "Comma" => Key::OEMComma,
        #[cfg(target_os = "windows")]
        "Period" => Key::OEMPeriod,
        #[cfg(target_os = "windows")]
        "Slash" => Key::OEM2,
        #[cfg(target_os = "windows")]
        "IntlBackslash" => Key::OEM102,

        #[cfg(not(target_os = "windows"))]
        "Digit0" => Key::Unicode('0'),
        #[cfg(not(target_os = "windows"))]
        "Digit1" => Key::Unicode('1'),
        #[cfg(not(target_os = "windows"))]
        "Digit2" => Key::Unicode('2'),
        #[cfg(not(target_os = "windows"))]
        "Digit3" => Key::Unicode('3'),
        #[cfg(not(target_os = "windows"))]
        "Digit4" => Key::Unicode('4'),
        #[cfg(not(target_os = "windows"))]
        "Digit5" => Key::Unicode('5'),
        #[cfg(not(target_os = "windows"))]
        "Digit6" => Key::Unicode('6'),
        #[cfg(not(target_os = "windows"))]
        "Digit7" => Key::Unicode('7'),
        #[cfg(not(target_os = "windows"))]
        "Digit8" => Key::Unicode('8'),
        #[cfg(not(target_os = "windows"))]
        "Digit9" => Key::Unicode('9'),
        #[cfg(not(target_os = "windows"))]
        "KeyA" => Key::Unicode('a'),
        #[cfg(not(target_os = "windows"))]
        "KeyB" => Key::Unicode('b'),
        #[cfg(not(target_os = "windows"))]
        "KeyC" => Key::Unicode('c'),
        #[cfg(not(target_os = "windows"))]
        "KeyD" => Key::Unicode('d'),
        #[cfg(not(target_os = "windows"))]
        "KeyE" => Key::Unicode('e'),
        #[cfg(not(target_os = "windows"))]
        "KeyF" => Key::Unicode('f'),
        #[cfg(not(target_os = "windows"))]
        "KeyG" => Key::Unicode('g'),
        #[cfg(not(target_os = "windows"))]
        "KeyH" => Key::Unicode('h'),
        #[cfg(not(target_os = "windows"))]
        "KeyI" => Key::Unicode('i'),
        #[cfg(not(target_os = "windows"))]
        "KeyJ" => Key::Unicode('j'),
        #[cfg(not(target_os = "windows"))]
        "KeyK" => Key::Unicode('k'),
        #[cfg(not(target_os = "windows"))]
        "KeyL" => Key::Unicode('l'),
        #[cfg(not(target_os = "windows"))]
        "KeyM" => Key::Unicode('m'),
        #[cfg(not(target_os = "windows"))]
        "KeyN" => Key::Unicode('n'),
        #[cfg(not(target_os = "windows"))]
        "KeyO" => Key::Unicode('o'),
        #[cfg(not(target_os = "windows"))]
        "KeyP" => Key::Unicode('p'),
        #[cfg(not(target_os = "windows"))]
        "KeyQ" => Key::Unicode('q'),
        #[cfg(not(target_os = "windows"))]
        "KeyR" => Key::Unicode('r'),
        #[cfg(not(target_os = "windows"))]
        "KeyS" => Key::Unicode('s'),
        #[cfg(not(target_os = "windows"))]
        "KeyT" => Key::Unicode('t'),
        #[cfg(not(target_os = "windows"))]
        "KeyU" => Key::Unicode('u'),
        #[cfg(not(target_os = "windows"))]
        "KeyV" => Key::Unicode('v'),
        #[cfg(not(target_os = "windows"))]
        "KeyW" => Key::Unicode('w'),
        #[cfg(not(target_os = "windows"))]
        "KeyX" => Key::Unicode('x'),
        #[cfg(not(target_os = "windows"))]
        "KeyY" => Key::Unicode('y'),
        #[cfg(not(target_os = "windows"))]
        "KeyZ" => Key::Unicode('z'),
        #[cfg(not(target_os = "windows"))]
        "Minus" => Key::Unicode('-'),
        #[cfg(not(target_os = "windows"))]
        "Equal" => Key::Unicode('='),
        #[cfg(not(target_os = "windows"))]
        "BracketLeft" => Key::Unicode('['),
        #[cfg(not(target_os = "windows"))]
        "BracketRight" => Key::Unicode(']'),
        #[cfg(not(target_os = "windows"))]
        "Backslash" => Key::Unicode('\\'),
        #[cfg(not(target_os = "windows"))]
        "Semicolon" => Key::Unicode(';'),
        #[cfg(not(target_os = "windows"))]
        "Quote" => Key::Unicode('\''),
        #[cfg(not(target_os = "windows"))]
        "Backquote" => Key::Unicode('`'),
        #[cfg(not(target_os = "windows"))]
        "Comma" => Key::Unicode(','),
        #[cfg(not(target_os = "windows"))]
        "Period" => Key::Unicode('.'),
        #[cfg(not(target_os = "windows"))]
        "Slash" => Key::Unicode('/'),

        _ => {
            let mut chars = key.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                #[cfg(target_os = "windows")]
                {
                    return Some(MappedDomKey::TextFallback(ch));
                }
                #[cfg(not(target_os = "windows"))]
                {
                    return Some(MappedDomKey::Key(Key::Unicode(ch)));
                }
            }
            return None;
        }
    };
    Some(MappedDomKey::Key(mapped))
}

#[cfg(all(test, feature = "desktop"))]
mod tests {
    use super::*;

    #[test]
    fn shift_digit2_maps_to_physical_key_not_shifted_unicode() {
        // When user holds Shift+2, browser sends ShiftLeft + Digit2 with key="@".
        // On keyup (if Shift is released first), browser sends Digit2 with key="2".
        // Both must map to the exact same physical key so Windows produces '@' and
        // never mismatches press/release or hits enigo's VkKeyScanExW shift-byte bug.
        let down = map_dom_key("Digit2", "@");
        let up = map_dom_key("Digit2", "2");
        assert_eq!(down, up);
        #[cfg(target_os = "windows")]
        {
            assert_eq!(down, Some(MappedDomKey::Key(Key::Num2)));
            assert_eq!(
                map_dom_key("ShiftLeft", "Shift"),
                Some(MappedDomKey::Key(Key::LShift))
            );
            assert_eq!(
                map_dom_key("ShiftRight", "Shift"),
                Some(MappedDomKey::Key(Key::RShift))
            );
            assert_eq!(
                map_dom_key("KeyA", "A"),
                Some(MappedDomKey::Key(Key::A))
            );
            assert_eq!(
                map_dom_key("Minus", "_"),
                Some(MappedDomKey::Key(Key::OEMMinus))
            );
            assert_eq!(
                map_dom_key("BracketLeft", "{"),
                Some(MappedDomKey::Key(Key::OEM4))
            );
            assert_eq!(
                map_dom_key("Slash", "?"),
                Some(MappedDomKey::Key(Key::OEM2))
            );
        }
    }

    #[test]
    fn unmapped_code_falls_back_safely_for_unicode_char() {
        let mapped = map_dom_key("Unidentified", "@");
        #[cfg(target_os = "windows")]
        assert_eq!(mapped, Some(MappedDomKey::TextFallback('@')));
        #[cfg(not(target_os = "windows"))]
        assert_eq!(mapped, Some(MappedDomKey::Key(Key::Unicode('@'))));
        assert_eq!(map_dom_key("Unidentified", "Dead"), None);
    }
}
