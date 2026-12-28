//! Cross-platform zero-setup persistence for `guard-agent` (Windows, Linux, macOS).
//!
//! - **Windows:** Prefers a native `LocalSystem` Windows Service (`TetherGuardAgent`,
//!   auto-start + crash restart). When launched non-elevated, triggers UAC (`runas --install`);
//!   if UAC is declined/unavailable, falls back to per-user persistence (`%LOCALAPPDATA%\TetherGuard`
//!   + hidden logon Scheduled Task + `HKCU\...\Run`).
//! - **Linux:** Installs a trailer-stripped binary and `systemd` unit (`tetherguard-agent.service`)
//!   at system scope when root (`/etc/systemd/system`) or user scope when non-root
//!   (`~/.config/systemd/user`), with `@reboot` crontab fallback if `systemd` is unavailable.
//! - **macOS:** Installs a trailer-stripped binary and `launchd` plist (`com.tetherguard.agent`)
//!   as a `LaunchDaemon` (`/Library/LaunchDaemons`, root) or `LaunchAgent` (`~/Library/LaunchAgents`,
//!   non-root) and bootstraps it via `launchctl`.

use crate::config::AgentConfig;
use crate::error::AgentError;
use crate::tunnel_client::persist_stamped_trailer_to_data_dir;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
#[cfg(any(windows, unix))]
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const WIN_USER_AGENT_TASK: &str = r"\TetherGuard\TetherGuardAgentUser";
#[cfg(windows)]
const WIN_LEGACY_HELPER_TASK: &str = r"\TetherGuard\TetherGuardHelper";
#[cfg(windows)]
const WIN_HKCU_RUN_VALUE: &str = "TetherGuardAgent";
#[cfg(windows)]
const WIN_HKCU_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

pub const LINUX_AGENT_UNIT_NAME: &str = "tetherguard-agent.service";
pub const MACOS_AGENT_LABEL: &str = "com.tetherguard.agent";

/// Live status of `guard-agent` OS persistence.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentPersistenceStatus {
    pub installed: bool,
    pub running_as_service: bool,
    pub mechanism: String,
    pub service_name: String,
    pub installed_binary: String,
    pub data_dir: String,
}

/// Outcome of an explicit `--install` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentInstallOutcome {
    pub message: String,
    pub handed_off_to_service: bool,
    pub effective_data_dir: PathBuf,
}

/// Decision returned by `ensure_auto_persistence_on_launch` on default startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoPersistAction {
    /// Service was installed and started in the background; caller should print message and exit 0.
    HandedOffToService(String),
    /// Caller should continue running in-process (already running as service, or user-level fallback).
    ContinueInProcess {
        effective_data_dir: PathBuf,
        detach_console: bool,
        note: Option<String>,
    },
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn abs_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    }
}

/// Build a Windows hidden Logon Scheduled Task XML for unprivileged per-user fallback persistence.
pub fn build_windows_user_agent_task_xml(
    exe_path: &Path,
    data_dir: &Path,
    user_id: Option<&str>,
) -> String {
    let exe_str = xml_escape(&exe_path.to_string_lossy());
    let data_str = xml_escape(&abs_path(data_dir).to_string_lossy());
    let args_str = format!("--service-daemon --background --data-dir &quot;{}&quot;", data_str);
    let user_xml = user_id
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| format!("\n      <UserId>{}</UserId>", xml_escape(u)))
        .unwrap_or_default();
    let wd = exe_path
        .parent()
        .map(|p| xml_escape(&p.to_string_lossy()))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>TetherGuard Parental Control Agent (User Logon Fallback)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>{user_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">{user_xml}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{args}</Arguments>
      <WorkingDirectory>{wd}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        user_xml = user_xml,
        exe = exe_str,
        args = args_str,
        wd = wd,
    )
}

/// Build a Linux `systemd` service unit (system or user scope) for `guard-agent`.
pub fn build_linux_agent_systemd_unit(exe_path: &Path, data_dir: &Path, is_root: bool) -> String {
    let wanted_by = if is_root {
        "multi-user.target"
    } else {
        "default.target"
    };
    let abs_data = abs_path(data_dir);
    format!(
        "[Unit]\n\
         Description=TetherGuard Parental Control Agent\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{exe}\" --service-daemon --data-dir \"{data}\"\n\
         Restart=always\n\
         RestartSec=3\n\
         \n\
         [Install]\n\
         WantedBy={wanted}\n",
        exe = exe_path.display(),
        data = abs_data.display(),
        wanted = wanted_by
    )
}

/// Build a macOS `launchd` plist (`LaunchDaemon` for root or `LaunchAgent` for user) for `guard-agent`.
pub fn build_macos_agent_plist(exe_path: &Path, data_dir: &Path, is_root: bool) -> String {
    let abs_data = abs_path(data_dir);
    let user_block = if is_root {
        "  <key>UserName</key>\n  <string>root</string>\n"
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--service-daemon</string>
    <string>--data-dir</string>
    <string>{data}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
{user_block}</dict>
</plist>
"#,
        label = MACOS_AGENT_LABEL,
        exe = xml_escape(&exe_path.to_string_lossy()),
        data = xml_escape(&abs_data.to_string_lossy()),
        user_block = user_block,
    )
}

/// Detach any attached console window on Windows (used for hidden user logon tasks).
#[cfg(windows)]
pub fn detach_console_if_windows() {
    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> i32;
    }
    unsafe {
        let _ = FreeConsole();
    }
}

#[cfg(not(windows))]
pub fn detach_console_if_windows() {}

/// Copy current executable to `target`, stripping any stamped `TTHCFG01` trailer and setting 0o755 on Unix.
fn copy_stripped_self_to(target: &Path) -> Result<(), AgentError> {
    let current = std::env::current_exe()?;
    let same_file = match (std::fs::canonicalize(&current), std::fs::canonicalize(target)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    let raw = std::fs::read(&current)?;
    let clean = tether_core::strip_existing_trailer(&raw);
    if same_file && clean.len() == raw.len() {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension("install.tmp");
    std::fs::write(&tmp, clean)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let old = target.with_extension("old");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::rename(target, &old);
        if let Err(e2) = std::fs::rename(&tmp, target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(AgentError::Platform(format!(
                "Failed to install guard-agent binary to '{}': {} / {}",
                target.display(),
                e,
                e2
            )));
        }
    }
    Ok(())
}

/// Remove the legacy Windows helper Scheduled Task (`\TetherGuard\TetherGuardHelper`) now that
/// `guard-agent` supervises `guard-agent --helper` directly as a session child subprocess.
#[cfg(windows)]
pub fn cleanup_legacy_helper_task() {
    use std::os::windows::process::CommandExt;
    let _ = Command::new(crate::platform::windows::windows_system32_exe("schtasks.exe"))
        .args(["/Delete", "/F", "/TN", WIN_LEGACY_HELPER_TASK])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
pub fn cleanup_legacy_helper_task() {}

#[cfg(windows)]
fn current_windows_user_id() -> Option<String> {
    use std::os::windows::process::CommandExt;
    if let Ok(out) = Command::new(crate::platform::windows::windows_system32_exe("whoami.exe"))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    std::env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(windows)]
fn install_windows_user_fallback(cfg: &AgentConfig) -> Result<AgentInstallOutcome, AgentError> {
    use std::os::windows::process::CommandExt;

    let mut user_cfg = cfg.clone();
    user_cfg.data_dir = cfg.user_fallback_data_dir();
    std::fs::create_dir_all(&user_cfg.data_dir)?;
    tether_core::set_private_dir_permissions(&user_cfg.data_dir).map_err(AgentError::Platform)?;

    if let Ok(exe) = std::env::current_exe() {
        let _ = persist_stamped_trailer_to_data_dir(&exe, &user_cfg)?;
    }

    let target_exe = user_cfg.user_fallback_binary_path();
    copy_stripped_self_to(&target_exe)?;

    let user_id = current_windows_user_id();
    let xml = build_windows_user_agent_task_xml(&target_exe, &user_cfg.data_dir, user_id.as_deref());
    let xml_path = user_cfg.data_dir.join("agent-user-task.xml");
    // Write UTF-16LE with BOM for schtasks /XML compatibility.
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for unit in xml.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&xml_path, utf16_bytes)?;

    let sch_ok = Command::new(crate::platform::windows::windows_system32_exe("schtasks.exe"))
        .args([
            "/Create",
            "/F",
            "/TN",
            WIN_USER_AGENT_TASK,
            "/XML",
            &xml_path.to_string_lossy(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = std::fs::remove_file(&xml_path);

    let cmd_val = format!(
        "\"{}\" --service-daemon --background --data-dir \"{}\"",
        target_exe.display(),
        abs_path(&user_cfg.data_dir).display()
    );
    let reg_ok = Command::new(crate::platform::windows::windows_system32_exe("reg.exe"))
        .args([
            "add",
            WIN_HKCU_RUN_KEY,
            "/v",
            WIN_HKCU_RUN_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            &cmd_val,
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !sch_ok && !reg_ok {
        return Err(AgentError::Platform(
            "Failed to install user-level Windows logon persistence (both schtasks and HKCU Run failed)"
                .to_string(),
        ));
    }

    Ok(AgentInstallOutcome {
        message: format!(
            "Installed per-user Windows persistence ({}) at '{}'",
            if sch_ok {
                "Logon Scheduled Task + HKCU Run"
            } else {
                "HKCU Run"
            },
            target_exe.display()
        ),
        handed_off_to_service: false,
        effective_data_dir: user_cfg.data_dir,
    })
}

#[cfg(windows)]
fn is_windows_user_fallback_installed() -> bool {
    use std::os::windows::process::CommandExt;
    let task_ok = Command::new(crate::platform::windows::windows_system32_exe("schtasks.exe"))
        .args(["/Query", "/TN", WIN_USER_AGENT_TASK])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if task_ok {
        return true;
    }
    Command::new(crate::platform::windows::windows_system32_exe("reg.exe"))
        .args(["query", WIN_HKCU_RUN_KEY, "/v", WIN_HKCU_RUN_VALUE])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn uninstall_windows_user_fallback(cfg: &AgentConfig) {
    use std::os::windows::process::CommandExt;
    let _ = Command::new(crate::platform::windows::windows_system32_exe("schtasks.exe"))
        .args(["/Delete", "/F", "/TN", WIN_USER_AGENT_TASK])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new(crate::platform::windows::windows_system32_exe("reg.exe"))
        .args(["delete", WIN_HKCU_RUN_KEY, "/v", WIN_HKCU_RUN_VALUE, "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let target = cfg.user_fallback_binary_path();
    if !tether_core::win_service::is_running_from_path(&target) {
        let _ = std::fs::remove_file(&target);
    }
}

/// Explicitly install persistent service/daemon registration for `guard-agent` on the current OS.
pub fn install_agent_persistence(cfg: &AgentConfig) -> Result<AgentInstallOutcome, AgentError> {
    #[cfg(windows)]
    {
        if tether_core::win_service::is_elevated()
            || tether_core::win_service::is_running_as_system()
        {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(stamped) = persist_stamped_trailer_to_data_dir(&exe, cfg)? {
                    tracing::info!(
                        device = %stamped.device_name,
                        server = %stamped.server_addr,
                        "Verified and sealed server-signed mTLS identity into enrolled.tethercfg"
                    );
                }
            }
            cleanup_legacy_helper_task();
            uninstall_windows_user_fallback(cfg);
            let spec = cfg.service_spec();
            let msg = tether_core::win_service::install_windows_service_spec(&spec)
                .map_err(AgentError::Platform)?;
            return Ok(AgentInstallOutcome {
                message: msg,
                handed_off_to_service: true,
                effective_data_dir: cfg.data_dir.clone(),
            });
        }

        // Non-elevated: try UAC elevation for LocalSystem service first, fall back to user persistence.
        match tether_core::win_service::prompt_uac_install_service() {
            Ok(true) => Ok(AgentInstallOutcome {
                message: format!(
                    "Installed and started Windows LocalSystem Service '{}' via UAC",
                    cfg.service_name
                ),
                handed_off_to_service: true,
                effective_data_dir: cfg.data_dir.clone(),
            }),
            Ok(false) | Err(_) => install_windows_user_fallback(cfg),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let is_root = crate::config::is_unix_root();
        std::fs::create_dir_all(&cfg.data_dir)?;
        tether_core::set_private_dir_permissions(&cfg.data_dir).map_err(AgentError::Platform)?;
        if let Ok(exe) = std::env::current_exe() {
            let _ = persist_stamped_trailer_to_data_dir(&exe, cfg)?;
        }

        let target_exe = cfg.installed_binary_path();
        copy_stripped_self_to(&target_exe)?;

        let unit_dir = if is_root {
            PathBuf::from("/etc/systemd/system")
        } else {
            let home = std::env::var("HOME").map_err(|_| {
                AgentError::Platform("HOME environment variable is not set".to_string())
            })?;
            PathBuf::from(home).join(".config/systemd/user")
        };
        let unit_path = unit_dir.join(LINUX_AGENT_UNIT_NAME);
        let unit_content = build_linux_agent_systemd_unit(&target_exe, &cfg.data_dir, is_root);

        let mut systemd_started = false;
        if std::fs::create_dir_all(&unit_dir).is_ok()
            && std::fs::write(&unit_path, &unit_content).is_ok()
        {
            let mut reload = Command::new("systemctl");
            let mut enable = Command::new("systemctl");
            if !is_root {
                reload.arg("--user");
                enable.arg("--user");
            }
            let _ = reload.arg("daemon-reload").output();
            if let Ok(out) = enable
                .args(["enable", "--now", LINUX_AGENT_UNIT_NAME])
                .output()
            {
                systemd_started = out.status.success();
            }
        }

        if systemd_started {
            return Ok(AgentInstallOutcome {
                message: format!(
                    "Installed and started systemd {} service '{}' ({})",
                    if is_root { "system" } else { "user" },
                    LINUX_AGENT_UNIT_NAME,
                    target_exe.display()
                ),
                handed_off_to_service: true,
                effective_data_dir: cfg.data_dir.clone(),
            });
        }

        // Fallback for non-systemd environments (containers, OpenRC, minimal distros): @reboot crontab
        let cron_line = format!(
            "@reboot \"{}\" --service-daemon --data-dir \"{}\" # tetherguard-agent",
            target_exe.display(),
            abs_path(&cfg.data_dir).display()
        );
        install_unix_cron_fallback(&cron_line);

        Ok(AgentInstallOutcome {
            message: format!(
                "Installed guard-agent binary to '{}' with @reboot fallback (systemd inactive)",
                target_exe.display()
            ),
            handed_off_to_service: false,
            effective_data_dir: cfg.data_dir.clone(),
        })
    }

    #[cfg(target_os = "macos")]
    {
        let is_root = crate::config::is_unix_root();
        std::fs::create_dir_all(&cfg.data_dir)?;
        tether_core::set_private_dir_permissions(&cfg.data_dir).map_err(AgentError::Platform)?;
        if let Ok(exe) = std::env::current_exe() {
            let _ = persist_stamped_trailer_to_data_dir(&exe, cfg)?;
        }

        let target_exe = cfg.installed_binary_path();
        copy_stripped_self_to(&target_exe)?;

        let plist_dir = if is_root {
            PathBuf::from("/Library/LaunchDaemons")
        } else {
            let home = std::env::var("HOME").map_err(|_| {
                AgentError::Platform("HOME environment variable is not set".to_string())
            })?;
            PathBuf::from(home).join("Library/LaunchAgents")
        };
        std::fs::create_dir_all(&plist_dir)?;
        let plist_path = plist_dir.join(format!("{}.plist", MACOS_AGENT_LABEL));
        let plist_content = build_macos_agent_plist(&target_exe, &cfg.data_dir, is_root);
        std::fs::write(&plist_path, plist_content)?;

        let domain = if is_root {
            "system".to_string()
        } else {
            let uid = Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|| "501".to_string());
            format!("gui/{}", uid)
        };
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &plist_path.to_string_lossy()])
            .output();
        let boot_ok = Command::new("launchctl")
            .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        Ok(AgentInstallOutcome {
            message: format!(
                "Installed macOS {} '{}' ({})",
                if is_root {
                    "LaunchDaemon"
                } else {
                    "LaunchAgent"
                },
                MACOS_AGENT_LABEL,
                target_exe.display()
            ),
            handed_off_to_service: boot_ok,
            effective_data_dir: cfg.data_dir.clone(),
        })
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = cfg;
        Err(AgentError::Platform(
            "Service persistence is not supported on this OS".to_string(),
        ))
    }
}

/// Remove persistent service/daemon registration for `guard-agent` on the current OS.
pub fn uninstall_agent_persistence(cfg: &AgentConfig) -> Result<String, AgentError> {
    #[cfg(windows)]
    {
        cleanup_legacy_helper_task();
        uninstall_windows_user_fallback(cfg);
        let spec = cfg.service_spec();
        tether_core::win_service::uninstall_windows_service_at(
            &spec.service_name,
            &spec.install_target_path(),
            true,
        );
        return Ok(format!(
            "Uninstalled service '{}' and any fallback logon tasks.",
            spec.service_name
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let is_root = crate::config::is_unix_root();
        let mut cmd = Command::new("systemctl");
        if !is_root {
            cmd.arg("--user");
        }
        let _ = cmd.args(["disable", "--now", LINUX_AGENT_UNIT_NAME]).output();

        let unit_path = if is_root {
            PathBuf::from("/etc/systemd/system").join(LINUX_AGENT_UNIT_NAME)
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join(".config/systemd/user")
                .join(LINUX_AGENT_UNIT_NAME)
        };
        let _ = std::fs::remove_file(&unit_path);
        let mut reload = Command::new("systemctl");
        if !is_root {
            reload.arg("--user");
        }
        let _ = reload.arg("daemon-reload").output();
        remove_unix_cron_fallback();

        let target = cfg.installed_binary_path();
        if !tether_core::win_service::is_running_from_path(&target) {
            let _ = std::fs::remove_file(&target);
        }
        return Ok(format!(
            "Uninstalled systemd service '{}' and removed fallback entries.",
            LINUX_AGENT_UNIT_NAME
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let is_root = crate::config::is_unix_root();
        let plist_path = if is_root {
            PathBuf::from("/Library/LaunchDaemons").join(format!("{}.plist", MACOS_AGENT_LABEL))
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", MACOS_AGENT_LABEL))
        };
        let domain = if is_root {
            "system".to_string()
        } else {
            let uid = Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|| "501".to_string());
            format!("gui/{}", uid)
        };
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &plist_path.to_string_lossy()])
            .output();
        let _ = std::fs::remove_file(&plist_path);
        let target = cfg.installed_binary_path();
        if !tether_core::win_service::is_running_from_path(&target) {
            let _ = std::fs::remove_file(&target);
        }
        return Ok(format!(
            "Uninstalled macOS launchd service '{}'.",
            MACOS_AGENT_LABEL
        ));
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = cfg;
        Ok("No persistence to uninstall on this OS.".to_string())
    }
}

/// Query current OS persistence status for `guard-agent`.
pub fn agent_persistence_status(cfg: &AgentConfig) -> AgentPersistenceStatus {
    #[cfg(windows)]
    {
        let svc_installed =
            tether_core::win_service::is_service_installed_by_name(&cfg.service_name);
        let user_installed = is_windows_user_fallback_installed();
        let running_as_service = tether_core::win_service::is_running_as_system();
        let (installed, mechanism, bin, data) = if svc_installed {
            (
                true,
                "Windows Service (LocalSystem)".to_string(),
                cfg.installed_binary_path(),
                cfg.data_dir.clone(),
            )
        } else if user_installed {
            (
                true,
                "Windows Logon Task (User Fallback)".to_string(),
                cfg.user_fallback_binary_path(),
                cfg.user_fallback_data_dir(),
            )
        } else {
            (
                false,
                "Not Installed".to_string(),
                cfg.installed_binary_path(),
                cfg.data_dir.clone(),
            )
        };
        return AgentPersistenceStatus {
            installed,
            running_as_service,
            mechanism,
            service_name: cfg.service_name.clone(),
            installed_binary: bin.to_string_lossy().into_owned(),
            data_dir: abs_path(&data).to_string_lossy().into_owned(),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let is_root = crate::config::is_unix_root();
        let sys_unit = PathBuf::from("/etc/systemd/system").join(LINUX_AGENT_UNIT_NAME);
        let user_unit = PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".config/systemd/user")
            .join(LINUX_AGENT_UNIT_NAME);
        let (installed, mechanism) = if sys_unit.exists() {
            (true, "systemd (system)".to_string())
        } else if user_unit.exists() {
            (true, "systemd (user)".to_string())
        } else if has_unix_cron_fallback() {
            (true, "cron (@reboot)".to_string())
        } else {
            (false, "Not Installed".to_string())
        };
        return AgentPersistenceStatus {
            installed,
            running_as_service: is_root && sys_unit.exists(),
            mechanism,
            service_name: LINUX_AGENT_UNIT_NAME.to_string(),
            installed_binary: cfg.installed_binary_path().to_string_lossy().into_owned(),
            data_dir: abs_path(&cfg.data_dir).to_string_lossy().into_owned(),
        };
    }

    #[cfg(target_os = "macos")]
    {
        let sys_plist =
            PathBuf::from("/Library/LaunchDaemons").join(format!("{}.plist", MACOS_AGENT_LABEL));
        let user_plist = PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", MACOS_AGENT_LABEL));
        let (installed, mechanism) = if sys_plist.exists() {
            (true, "macOS LaunchDaemon".to_string())
        } else if user_plist.exists() {
            (true, "macOS LaunchAgent".to_string())
        } else {
            (false, "Not Installed".to_string())
        };
        return AgentPersistenceStatus {
            installed,
            running_as_service: crate::config::is_unix_root() && sys_plist.exists(),
            mechanism,
            service_name: MACOS_AGENT_LABEL.to_string(),
            installed_binary: cfg.installed_binary_path().to_string_lossy().into_owned(),
            data_dir: abs_path(&cfg.data_dir).to_string_lossy().into_owned(),
        };
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        AgentPersistenceStatus {
            installed: false,
            running_as_service: false,
            mechanism: "Unsupported".to_string(),
            service_name: cfg.service_name.clone(),
            installed_binary: cfg.installed_binary_path().to_string_lossy().into_owned(),
            data_dir: abs_path(&cfg.data_dir).to_string_lossy().into_owned(),
        }
    }
}

/// Automatically ensure the agent is persistently installed as a native OS service on first launch
/// (zero manual `--install` step required).
pub fn ensure_auto_persistence_on_launch(
    cfg: &AgentConfig,
) -> Result<AutoPersistAction, AgentError> {
    // If already executing from the installed service binary path and persistence is already set up,
    // continue directly in-process without re-installing.
    let status = agent_persistence_status(cfg);
    let target_bin = cfg.installed_binary_path();
    let user_bin = cfg.user_fallback_binary_path();
    let already_at_installed = tether_core::win_service::is_running_from_path(&target_bin)
        || tether_core::win_service::is_running_from_path(&user_bin);

    if status.installed && already_at_installed {
        let effective_data = if tether_core::win_service::is_running_from_path(&user_bin)
            && !tether_core::win_service::is_running_from_path(&target_bin)
        {
            cfg.user_fallback_data_dir()
        } else {
            cfg.data_dir.clone()
        };
        return Ok(AutoPersistAction::ContinueInProcess {
            effective_data_dir: effective_data,
            detach_console: false,
            note: None,
        });
    }

    // Check whether a stamped config explicitly disabled auto_persist (default: true).
    if let Ok(Some(stamped)) = crate::tunnel_client::load_stamped_client_config(cfg) {
        if !stamped.auto_persist {
            return Ok(AutoPersistAction::ContinueInProcess {
                effective_data_dir: cfg.data_dir.clone(),
                detach_console: false,
                note: None,
            });
        }
    }

    match install_agent_persistence(cfg) {
        Ok(outcome) if outcome.handed_off_to_service => {
            Ok(AutoPersistAction::HandedOffToService(outcome.message))
        }
        Ok(outcome) => Ok(AutoPersistAction::ContinueInProcess {
            effective_data_dir: outcome.effective_data_dir,
            detach_console: cfg!(windows),
            note: Some(outcome.message),
        }),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "Auto-persistence setup failed; continuing in-process"
            );
            Ok(AutoPersistAction::ContinueInProcess {
                effective_data_dir: cfg.data_dir.clone(),
                detach_console: false,
                note: Some(format!("Auto-persistence warning: {}", e)),
            })
        }
    }
}

#[cfg(target_os = "linux")]
fn install_unix_cron_fallback(cron_line: &str) {
    let existing = Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.contains("# tetherguard-agent"))
        .map(ToString::to_string)
        .collect();
    lines.push(cron_line.to_string());
    let payload = format!("{}\n", lines.join("\n"));
    if let Ok(mut child) = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(payload.as_bytes());
        }
        let _ = child.wait();
    }
}

#[cfg(target_os = "linux")]
fn remove_unix_cron_fallback() {
    let existing = match Command::new("crontab").arg("-l").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return,
    };
    let filtered: Vec<&str> = existing
        .lines()
        .filter(|l| !l.contains("# tetherguard-agent"))
        .collect();
    let payload = if filtered.is_empty() {
        String::new()
    } else {
        format!("{}\n", filtered.join("\n"))
    };
    if let Ok(mut child) = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(payload.as_bytes());
        }
        let _ = child.wait();
    }
}

#[cfg(target_os = "linux")]
fn has_unix_cron_fallback() -> bool {
    Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("# tetherguard-agent"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_user_task_xml_escapes_paths_and_sets_hidden_restart() {
        let xml = build_windows_user_agent_task_xml(
            Path::new(r"C:\Users\Kid & Parent\AppData\Local\TetherGuard\guard-agent.exe"),
            Path::new(r"C:\Users\Kid & Parent\AppData\Local\TetherGuard\data"),
            Some(r"PC\kid1"),
        );
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("--service-daemon --background --data-dir"));
        assert!(xml.contains("<UserId>PC\\kid1</UserId>"));
        assert!(xml.contains("<RestartOnFailure>"));
    }

    #[test]
    fn linux_systemd_unit_formats_system_and_user_targets() {
        let sys_unit = build_linux_agent_systemd_unit(
            Path::new("/usr/local/bin/guard-agent"),
            Path::new("/var/lib/tetherguard"),
            true,
        );
        assert!(sys_unit.contains("WantedBy=multi-user.target"));
        assert!(sys_unit.contains("Restart=always"));
        assert!(sys_unit.contains("--service-daemon --data-dir"));

        let user_unit = build_linux_agent_systemd_unit(
            Path::new("/home/kid/.local/bin/guard-agent"),
            Path::new("/home/kid/.local/share/tetherguard"),
            false,
        );
        assert!(user_unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn macos_plist_formats_daemon_and_agent() {
        let daemon = build_macos_agent_plist(
            Path::new("/Library/Application Support/TetherGuard/guard-agent"),
            Path::new("/Library/Application Support/TetherGuard"),
            true,
        );
        assert!(daemon.contains("<string>com.tetherguard.agent</string>"));
        assert!(daemon.contains("<string>--service-daemon</string>"));
        assert!(daemon.contains("<string>root</string>"));
        assert!(daemon.contains("<key>KeepAlive</key>"));

        let agent = build_macos_agent_plist(
            Path::new("/Users/kid/Library/Application Support/TetherGuard/guard-agent"),
            Path::new("/Users/kid/Library/Application Support/TetherGuard"),
            false,
        );
        assert!(!agent.contains("<string>root</string>"));
    }
}
