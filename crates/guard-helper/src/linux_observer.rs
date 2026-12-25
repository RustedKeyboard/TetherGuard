#[cfg(target_os = "linux")]
use crate::error::HelperError;
#[cfg(target_os = "linux")]
use crate::observer::ActivitySample;

/// Parse the hexadecimal active window ID from `xprop -root _NET_ACTIVE_WINDOW`.
/// Returns `None` when no window is focused (`0x0`) or output is unparseable.
pub fn parse_xprop_active_window_id(stdout: &str) -> Option<String> {
    let after_hash = stdout.split('#').nth(1)?;
    let token = after_hash
        .split(|c: char| c.is_whitespace() || c == ',')
        .find(|s| !s.is_empty())?;
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed == "0x0" || trimmed == "0" {
        return None;
    }
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if u64::from_str_radix(hex, 16).ok().filter(|&v| v != 0).is_some() {
            return Some(trimmed.to_string());
        }
        return None;
    }
    None
}

/// Extract the first quoted string after `=` on an `xprop` line.
fn extract_first_quoted(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let start = rhs.find('"')?;
    let rest = &rhs[start + 1..];
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

/// Extract all quoted strings after `=` on an `xprop` line (e.g., `WM_CLASS`).
fn extract_all_quoted(line: &str) -> Vec<String> {
    let Some((_, rhs)) = line.split_once('=') else {
        return Vec::new();
    };
    let mut results = Vec::new();
    let mut in_quote = false;
    let mut escaped = false;
    let mut cur = String::new();
    for ch in rhs.chars() {
        if !in_quote {
            if ch == '"' {
                in_quote = true;
                cur.clear();
            }
            continue;
        }
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            results.push(cur.clone());
            in_quote = false;
            continue;
        }
        cur.push(ch);
    }
    results
}

/// Parse combined `xprop -id <id> _NET_WM_NAME WM_NAME _NET_WM_PID WM_CLASS` output into
/// `(window_title, pid, wm_class_fallback)`.
pub fn parse_xprop_window_metadata(stdout: &str) -> (String, Option<u32>, Option<String>) {
    let mut net_wm_name: Option<String> = None;
    let mut wm_name: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut wm_class: Option<String> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("_NET_WM_NAME") {
            if let Some(title) = extract_first_quoted(trimmed) {
                if !title.is_empty() {
                    net_wm_name = Some(title);
                }
            }
        } else if trimmed.starts_with("WM_NAME(") || trimmed.starts_with("WM_NAME ") {
            if let Some(title) = extract_first_quoted(trimmed) {
                if !title.is_empty() {
                    wm_name = Some(title);
                }
            }
        } else if trimmed.starts_with("_NET_WM_PID") {
            if let Some((_, rhs)) = trimmed.split_once('=') {
                if let Ok(parsed) = rhs.trim().parse::<u32>() {
                    if parsed > 0 {
                        pid = Some(parsed);
                    }
                }
            }
        } else if trimmed.starts_with("WM_CLASS") {
            let quoted = extract_all_quoted(trimmed);
            // Prefer the class name (2nd string) or fall back to instance name (1st string).
            let chosen = quoted
                .get(1)
                .or_else(|| quoted.first())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if chosen.is_some() {
                wm_class = chosen;
            }
        }
    }

    let title = net_wm_name.or(wm_name).unwrap_or_default();
    (title, pid, wm_class)
}

/// Parse `hyprctl activewindow -j` output into `(title, class, pid)`.
pub fn parse_hyprctl_active_window(json_str: &str) -> Option<(String, String, Option<u32>)> {
    let val: serde_json::Value = serde_json::from_str(json_str).ok()?;
    let obj = val.as_object()?;
    let title = obj
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    let class = obj
        .get("class")
        .or_else(|| obj.get("initialClass"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    let pid = obj
        .get("pid")
        .and_then(|v| v.as_u64())
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0);
    if title.is_empty() && class.is_empty() && pid.is_none() {
        return None;
    }
    Some((title, class, pid))
}

/// Recursively locate the focused node in `swaymsg -t get_tree` (or `i3-msg -t get_tree`) JSON.
pub fn parse_sway_tree_focused(json_str: &str) -> Option<(String, String, Option<u32>)> {
    fn find_focused(node: &serde_json::Value) -> Option<(String, String, Option<u32>)> {
        if node.get("focused").and_then(|v| v.as_bool()) == Some(true) {
            let title = node
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_string();
            let app_id = node
                .get("app_id")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    node.get("window_properties")
                        .and_then(|wp| wp.get("class"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or_default()
                .trim()
                .to_string();
            let pid = node
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|p| u32::try_from(p).ok())
                .filter(|&p| p > 0);
            if !title.is_empty() || !app_id.is_empty() || pid.is_some() {
                return Some((title, app_id, pid));
            }
        }
        for key in ["nodes", "floating_nodes"] {
            if let Some(children) = node.get(key).and_then(|v| v.as_array()) {
                for child in children {
                    if let Some(found) = find_focused(child) {
                        return Some(found);
                    }
                }
            }
        }
        None
    }

    let val: serde_json::Value = serde_json::from_str(json_str).ok()?;
    find_focused(&val)
}

/// Parse `gdbus call ... GetIdletime` / `GetSessionIdleTime` output (e.g., `(uint64 42310,)`).
pub fn parse_gdbus_idle_ms(stdout: &str) -> Option<u64> {
    for token in stdout
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .split(|c: char| c.is_whitespace() || c == ',')
    {
        if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
            return token.parse::<u64>().ok();
        }
    }
    None
}

/// Parse `xprintidle` or `xssstate -i` output (plain millisecond integer).
pub fn parse_xprintidle_ms(stdout: &str) -> Option<u64> {
    stdout.trim().parse::<u64>().ok()
}

/// Parse `/proc/uptime` first field (seconds since boot).
pub fn parse_proc_uptime_secs(contents: &str) -> Option<f64> {
    contents.split_whitespace().next()?.parse::<f64>().ok()
}

/// Parse `loginctl show-session <id> -p IdleHint -p IdleSinceHintMonotonic` output.
pub fn parse_loginctl_idle_secs(stdout: &str, uptime_secs: f64) -> Option<u64> {
    let mut idle_hint: Option<bool> = None;
    let mut idle_since_usec: Option<u64> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("IdleHint=") {
            idle_hint = match val.trim() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            };
        } else if let Some(val) = trimmed.strip_prefix("IdleSinceHintMonotonic=") {
            idle_since_usec = val.trim().parse::<u64>().ok();
        }
    }
    match idle_hint {
        Some(false) => Some(0),
        Some(true) => {
            let since = idle_since_usec?;
            if since == 0 || !uptime_secs.is_finite() || uptime_secs < 0.0 {
                return Some(0);
            }
            let now_usec = (uptime_secs * 1_000_000.0) as u64;
            Some(now_usec.saturating_sub(since) / 1_000_000)
        }
        None => None,
    }
}

/// Return `true` when an ALSA `/proc/asound/card*/pcm*p/sub*/status` file indicates active playback.
pub fn parse_alsa_pcm_running(status_contents: &str) -> bool {
    status_contents.lines().any(|line| {
        let t = line.trim();
        t.eq_ignore_ascii_case("state: RUNNING")
    })
}

/// Return `true` when `pactl list sink-inputs` or `pactl list short sinks` reports an active stream.
pub fn parse_pactl_sink_inputs_running(stdout: &str) -> bool {
    let mut in_sink_input = false;
    let mut saw_corked_no = false;
    let mut saw_running_state = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Sink Input #") {
            if in_sink_input && (saw_running_state || saw_corked_no) {
                return true;
            }
            in_sink_input = true;
            saw_corked_no = false;
            saw_running_state = false;
        } else if trimmed.eq_ignore_ascii_case("State: RUNNING") {
            saw_running_state = true;
        } else if trimmed.eq_ignore_ascii_case("Corked: no") {
            saw_corked_no = true;
        } else if !in_sink_input && trimmed.ends_with("RUNNING") {
            return true;
        }
    }
    in_sink_input && (saw_running_state || saw_corked_no)
}

/// Return `true` when `wpctl status` reports an active audio playback stream (or RUNNING state).
pub fn parse_wpctl_audio_active(stdout: &str) -> bool {
    let mut in_streams = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains("Streams:") {
            in_streams = true;
            continue;
        }
        if in_streams && trimmed.is_empty() {
            in_streams = false;
            continue;
        }
        if in_streams && trimmed.contains("[active]") {
            return true;
        }
        if trimmed.contains("RUNNING") {
            return true;
        }
    }
    false
}

/// Sample the active Linux desktop session (X11 or Wayland):
/// - foreground window title & process name
/// - idle duration in seconds
/// - active audio playback status
#[cfg(target_os = "linux")]
pub fn sample_linux_activity() -> Result<ActivitySample, HelperError> {
    let mut sample = ActivitySample::default();

    // 1. Active window title & process name (X11 xprop -> Hyprland -> Sway/i3).
    if let Some((title, process)) = query_x11_active_window()
        .or_else(query_hyprland_active_window)
        .or_else(query_sway_active_window)
    {
        sample.active_window_title = title;
        sample.active_process_name = process;
    }

    // 2. Idle time in seconds (prefer native Wayland/D-Bus idle monitor when WAYLAND_DISPLAY is set).
    let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
    sample.idle_secs = query_linux_idle_secs(is_wayland).unwrap_or(0);

    // 3. Active audio playback (zero-subprocess ALSA /proc scan -> pactl -> wpctl).
    sample.audio_playing = query_alsa_audio_playing()
        || query_pactl_audio_playing()
        || query_wpctl_audio_playing();

    Ok(sample)
}

#[cfg(target_os = "linux")]
fn resolve_proc_name(pid: u32) -> Option<String> {
    if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        let name = comm.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    if let Ok(exe_path) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
        if let Some(base) = exe_path.file_name().and_then(|s| s.to_str()) {
            let trimmed = base.strip_suffix(" (deleted)").unwrap_or(base).trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn query_x11_active_window() -> Option<(String, String)> {
    let out = std::process::Command::new("xprop")
        .args(["-root", "_NET_ACTIVE_WINDOW"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let id = parse_xprop_active_window_id(&String::from_utf8_lossy(&out.stdout))?;
    let meta_out = std::process::Command::new("xprop")
        .args(["-id", &id, "_NET_WM_NAME", "WM_NAME", "_NET_WM_PID", "WM_CLASS"])
        .output()
        .ok()?;
    if !meta_out.status.success() {
        return None;
    }
    let (title, pid, wm_class) =
        parse_xprop_window_metadata(&String::from_utf8_lossy(&meta_out.stdout));
    let process = pid
        .and_then(resolve_proc_name)
        .or(wm_class)
        .unwrap_or_default();
    if title.is_empty() && process.is_empty() {
        return None;
    }
    Some((title, process))
}

#[cfg(target_os = "linux")]
fn query_hyprland_active_window() -> Option<(String, String)> {
    let out = std::process::Command::new("hyprctl")
        .args(["activewindow", "-j"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let (title, class, pid) =
        parse_hyprctl_active_window(&String::from_utf8_lossy(&out.stdout))?;
    let process = pid
        .and_then(resolve_proc_name)
        .filter(|s| !s.is_empty())
        .unwrap_or(class);
    Some((title, process))
}

#[cfg(target_os = "linux")]
fn query_sway_active_window() -> Option<(String, String)> {
    let out = std::process::Command::new("swaymsg")
        .args(["-t", "get_tree"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let (title, app_id, pid) =
        parse_sway_tree_focused(&String::from_utf8_lossy(&out.stdout))?;
    let process = pid
        .and_then(resolve_proc_name)
        .filter(|s| !s.is_empty())
        .unwrap_or(app_id);
    Some((title, process))
}

#[cfg(target_os = "linux")]
fn query_xprintidle_secs() -> Option<u64> {
    let out = std::process::Command::new("xprintidle").output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_xprintidle_ms(&String::from_utf8_lossy(&out.stdout)).map(|ms| ms / 1000)
}

#[cfg(target_os = "linux")]
fn query_xssstate_secs() -> Option<u64> {
    let out = std::process::Command::new("xssstate")
        .arg("-i")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_xprintidle_ms(&String::from_utf8_lossy(&out.stdout)).map(|ms| ms / 1000)
}

#[cfg(target_os = "linux")]
fn query_gdbus_mutter_idle_secs() -> Option<u64> {
    let out = std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.gnome.Mutter.IdleMonitor",
            "--object-path",
            "/org/gnome/Mutter/IdleMonitor/Core",
            "--method",
            "org.gnome.Mutter.IdleMonitor.GetIdletime",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_gdbus_idle_ms(&String::from_utf8_lossy(&out.stdout)).map(|ms| ms / 1000)
}

#[cfg(target_os = "linux")]
fn query_gdbus_screensaver_idle_secs() -> Option<u64> {
    let out = std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.ScreenSaver",
            "--object-path",
            "/org/freedesktop/ScreenSaver",
            "--method",
            "org.freedesktop.ScreenSaver.GetSessionIdleTime",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_gdbus_idle_ms(&String::from_utf8_lossy(&out.stdout)).map(|ms| ms / 1000)
}

#[cfg(target_os = "linux")]
fn query_loginctl_idle_secs() -> Option<u64> {
    let session_id = std::env::var("XDG_SESSION_ID").ok().filter(|s| !s.trim().is_empty());
    let args: Vec<&str> = match session_id.as_deref() {
        Some(sid) => vec!["show-session", sid, "-p", "IdleHint", "-p", "IdleSinceHintMonotonic"],
        None => vec!["show-session", "-p", "IdleHint", "-p", "IdleSinceHintMonotonic"],
    };
    let out = std::process::Command::new("loginctl")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| parse_proc_uptime_secs(&s))
        .unwrap_or(0.0);
    parse_loginctl_idle_secs(&String::from_utf8_lossy(&out.stdout), uptime)
}

#[cfg(target_os = "linux")]
fn query_linux_idle_secs(is_wayland: bool) -> Option<u64> {
    if is_wayland {
        query_gdbus_mutter_idle_secs()
            .or_else(query_gdbus_screensaver_idle_secs)
            .or_else(query_xprintidle_secs)
            .or_else(query_loginctl_idle_secs)
    } else {
        query_xprintidle_secs()
            .or_else(query_gdbus_mutter_idle_secs)
            .or_else(query_gdbus_screensaver_idle_secs)
            .or_else(query_xssstate_secs)
            .or_else(query_loginctl_idle_secs)
    }
}

#[cfg(target_os = "linux")]
fn query_alsa_audio_playing() -> bool {
    let Ok(cards) = std::fs::read_dir("/proc/asound") else {
        return false;
    };
    for card in cards.flatten() {
        let cname = card.file_name();
        if !cname.to_string_lossy().starts_with("card") {
            continue;
        }
        let Ok(pcms) = std::fs::read_dir(card.path()) else {
            continue;
        };
        for pcm in pcms.flatten() {
            let pname = pcm.file_name();
            let pstr = pname.to_string_lossy();
            if !pstr.starts_with("pcm") || !pstr.ends_with('p') {
                continue;
            }
            let Ok(subs) = std::fs::read_dir(pcm.path()) else {
                continue;
            };
            for sub in subs.flatten() {
                if !sub.file_name().to_string_lossy().starts_with("sub") {
                    continue;
                }
                let status_path = sub.path().join("status");
                if let Ok(content) = std::fs::read_to_string(status_path) {
                    if parse_alsa_pcm_running(&content) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn query_pactl_audio_playing() -> bool {
    let Ok(out) = std::process::Command::new("pactl")
        .args(["list", "sink-inputs"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    parse_pactl_sink_inputs_running(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "linux")]
fn query_wpctl_audio_playing() -> bool {
    let Ok(out) = std::process::Command::new("wpctl")
        .arg("status")
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    parse_wpctl_audio_active(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xprop_window_id_and_metadata() {
        assert_eq!(
            parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007\n")
                .as_deref(),
            Some("0x3a00007")
        );
        assert_eq!(
            parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\n"),
            None
        );

        let meta = "\
_NET_WM_NAME(UTF8_STRING) = \"Mozilla Firefox\"
WM_NAME(STRING) = \"Fallback Title\"
_NET_WM_PID(CARDINAL) = 4242
WM_CLASS(STRING) = \"Navigator\", \"firefox\"
";
        let (title, pid, class) = parse_xprop_window_metadata(meta);
        assert_eq!(title, "Mozilla Firefox");
        assert_eq!(pid, Some(4242));
        assert_eq!(class.as_deref(), Some("firefox"));
    }

    #[test]
    fn parses_wayland_compositor_outputs() {
        let hypr = r#"{"title":"YouTube - Chromium","class":"chromium","pid":7890}"#;
        assert_eq!(
            parse_hyprctl_active_window(hypr),
            Some(("YouTube - Chromium".to_string(), "chromium".to_string(), Some(7890)))
        );

        let sway = r#"{
            "focused": false,
            "nodes": [
                {
                    "focused": true,
                    "name": "Minecraft 1.21",
                    "app_id": "minecraft-launcher",
                    "pid": 5555
                }
            ]
        }"#;
        assert_eq!(
            parse_sway_tree_focused(sway),
            Some(("Minecraft 1.21".to_string(), "minecraft-launcher".to_string(), Some(5555)))
        );
    }

    #[test]
    fn parses_idle_timers_across_backends() {
        assert_eq!(parse_gdbus_idle_ms("(uint64 42310,)\n"), Some(42310));
        assert_eq!(parse_gdbus_idle_ms("(uint32 9000,)\n"), Some(9000));
        assert_eq!(parse_xprintidle_ms("18500\n"), Some(18500));
        assert_eq!(parse_proc_uptime_secs("1234.56 5678.90\n"), Some(1234.56));

        let idle_yes = "IdleHint=yes\nIdleSinceHintMonotonic=1000000000\n";
        assert_eq!(parse_loginctl_idle_secs(idle_yes, 1045.0), Some(45));
        let idle_no = "IdleHint=no\nIdleSinceHintMonotonic=0\n";
        assert_eq!(parse_loginctl_idle_secs(idle_no, 1045.0), Some(0));
    }

    #[test]
    fn parses_audio_playback_backends() {
        assert!(parse_alsa_pcm_running("state: RUNNING\nowner_pid: 1234\n"));
        assert!(!parse_alsa_pcm_running("closed\n"));

        let pactl = "\
Sink Input #42
    Corked: no
    State: RUNNING
";
        assert!(parse_pactl_sink_inputs_running(pactl));
        assert!(!parse_pactl_sink_inputs_running("Sink Input #9\n    Corked: yes\n"));

        let wpctl = "\
Audio
 ├─ Sinks:
 │  *   47. Built-in Audio [vol: 0.75]
 └─ Streams:
        55. Firefox
             56. output_FL       > Built-in Audio:playback_FL [active]
";
        assert!(parse_wpctl_audio_active(wpctl));
        assert!(!parse_wpctl_audio_active("Audio\n └─ Streams:\n\nVideo\n"));
    }
}
