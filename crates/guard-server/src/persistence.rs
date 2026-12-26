//! Cross-platform opt-in persistence for `guard-server` (Windows, Linux, macOS).
//!
//! Exposed via both the Parent Web UI **Settings** tab (`GET`/`POST /api/v1/server/persistence`)
//! and the `guard-server service <install|uninstall|status>` CLI.
//!
//! - **Windows:** Installs a native `LocalSystem` Windows Service (`TetherGuardServer`, boot-time
//!   auto-start + crash recovery) when elevated, or a hidden Windows Logon Scheduled Task
//!   (`TetherGuard-Server` with `--background` and crash restart) when non-elevated.
//! - **Linux:** Installs `/etc/systemd/system/tetherguard-server.service` (root) or
//!   `~/.config/systemd/user/tetherguard-server.service` (user), with `@reboot` crontab fallback.
//! - **macOS:** Installs `/Library/LaunchDaemons/com.tetherguard.server.plist` (root) or
//!   `~/Library/LaunchAgents/com.tetherguard.server.plist` (user).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
#[cfg(any(windows, unix))]
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const WIN_SERVER_SERVICE_NAME: &str = "TetherGuardServer";
pub const WIN_SERVER_TASK_NAME: &str = "TetherGuard-Server";
pub const LINUX_SERVER_UNIT_NAME: &str = "tetherguard-server.service";
pub const MACOS_SERVER_LABEL: &str = "com.tetherguard.server";

/// Effective runtime parameters preserved when installing `guard-server` persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerRuntimeSpec {
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub http_bind: String,
    pub tunnel_bind: String,
    pub extra_args: Vec<String>,
    pub running_as_service: bool,
}

impl ServerRuntimeSpec {
    pub fn from_defaults(data_dir: PathBuf, http_bind: String, tunnel_bind: String) -> Self {
        Self {
            config_path: None,
            data_dir,
            http_bind,
            tunnel_bind,
            extra_args: Vec::new(),
            running_as_service: false,
        }
    }
}

/// JSON status returned by `GET /api/v1/server/persistence` and `guard-server service status`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerPersistenceStatus {
    pub installed: bool,
    pub running_as_service: bool,
    pub mechanism: String,
    pub service_or_task_name: String,
    pub executable_path: String,
    pub data_dir: String,
    pub can_install_system_service: bool,
    pub note: Option<String>,
}

/// Abstract backend so API integration tests can verify persistence endpoints & audit logs
/// without mutating host Windows Scheduled Tasks / systemd / launchd.
pub trait ServerPersistenceBackend: Send + Sync {
    fn status(&self, spec: &ServerRuntimeSpec) -> ServerPersistenceStatus;
    fn install(&self, spec: &ServerRuntimeSpec, start_now: bool) -> Result<String, String>;
    fn uninstall(&self, spec: &ServerRuntimeSpec) -> Result<String, String>;
}

/// Default OS-backed persistence implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeServerPersistence;

impl ServerPersistenceBackend for NativeServerPersistence {
    fn status(&self, spec: &ServerRuntimeSpec) -> ServerPersistenceStatus {
        status(spec)
    }

    fn install(&self, spec: &ServerRuntimeSpec, start_now: bool) -> Result<String, String> {
        install(spec, start_now)
    }

    fn uninstall(&self, spec: &ServerRuntimeSpec) -> Result<String, String> {
        uninstall(spec)
    }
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

fn quote_arg(s: &str) -> String {
    if s.contains(' ') || s.contains('\t') {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(not(windows))]
fn is_unix_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    return first == "0";
                }
            }
        }
    }
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// Build CLI arguments vector preserving config, data directory, and bind addresses.
pub fn build_server_args_vec(spec: &ServerRuntimeSpec, include_background: bool) -> Vec<String> {
    let mut parts = Vec::new();
    if include_background {
        parts.push("--background".to_string());
    }
    if let Some(ref cfg_path) = spec.config_path {
        parts.push("--config".to_string());
        parts.push(abs_path(cfg_path).to_string_lossy().into_owned());
    }
    parts.push("--data-dir".to_string());
    parts.push(abs_path(&spec.data_dir).to_string_lossy().into_owned());
    parts.push("--http-bind".to_string());
    parts.push(spec.http_bind.clone());
    parts.push("--tunnel-bind".to_string());
    parts.push(spec.tunnel_bind.clone());
    parts.extend(spec.extra_args.iter().cloned());
    parts
}

/// Build space-separated quoted CLI arguments string.
pub fn build_server_args_str(spec: &ServerRuntimeSpec, include_background: bool) -> String {
    build_server_args_vec(spec, include_background)
        .into_iter()
        .map(|a| quote_arg(&a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Build Windows hidden Logon Scheduled Task XML for `guard-server`.
pub fn build_windows_server_task_xml(
    exe_path: &Path,
    spec: &ServerRuntimeSpec,
    work_dir: &Path,
) -> String {
    let exe_str = xml_escape(&exe_path.to_string_lossy());
    let args_esc = xml_escape(&build_server_args_str(spec, true));
    let wd_esc = xml_escape(&work_dir.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>TetherGuard Parent Control Plane Server (Auto-Start)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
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
        exe = exe_str,
        args = args_esc,
        wd = wd_esc,
    )
}

/// Build Linux `systemd` unit file (system or user scope) for `guard-server`.
pub fn build_linux_server_systemd_unit(
    exe_path: &Path,
    spec: &ServerRuntimeSpec,
    work_dir: &Path,
    is_root: bool,
) -> String {
    let wanted_by = if is_root {
        "multi-user.target"
    } else {
        "default.target"
    };
    let args = build_server_args_str(spec, false);
    format!(
        "[Unit]\n\
         Description=TetherGuard Parent Control Plane Server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory=\"{wd}\"\n\
         ExecStart=\"{exe}\" {args}\n\
         Restart=always\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy={wanted}\n",
        wd = work_dir.display(),
        exe = exe_path.display(),
        args = args,
        wanted = wanted_by,
    )
}

/// Build macOS `launchd` plist (`LaunchDaemon` or `LaunchAgent`) for `guard-server`.
pub fn build_macos_server_plist(
    exe_path: &Path,
    spec: &ServerRuntimeSpec,
    work_dir: &Path,
) -> String {
    let mut prog_args = vec![format!(
        "    <string>{}</string>",
        xml_escape(&exe_path.to_string_lossy())
    )];
    for a in build_server_args_vec(spec, false) {
        prog_args.push(format!("    <string>{}</string>", xml_escape(&a)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>WorkingDirectory</key>
  <string>{wd}</string>
  <key>ProgramArguments</key>
  <array>
{args}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#,
        label = MACOS_SERVER_LABEL,
        wd = xml_escape(&work_dir.to_string_lossy()),
        args = prog_args.join("\n"),
    )
}

/// Detach any attached Windows console window (used when launched with `--background`).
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

#[cfg(windows)]
fn is_windows_task_installed() -> bool {
    use std::os::windows::process::CommandExt;
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", WIN_SERVER_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Query current OS persistence status for `guard-server`.
pub fn status(spec: &ServerRuntimeSpec) -> ServerPersistenceStatus {
    let exe_str = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let data_str = abs_path(&spec.data_dir).to_string_lossy().into_owned();

    #[cfg(windows)]
    {
        let elevated = tether_core::win_service::is_elevated()
            || tether_core::win_service::is_running_as_system();
        let svc_installed =
            tether_core::win_service::is_service_installed_by_name(WIN_SERVER_SERVICE_NAME);
        let task_installed = is_windows_task_installed();

        let (installed, mechanism, name, note) = if svc_installed {
            (
                true,
                "Windows Service (LocalSystem)".to_string(),
                WIN_SERVER_SERVICE_NAME.to_string(),
                Some("Starts automatically at system boot before user login.".to_string()),
            )
        } else if task_installed {
            (
                true,
                "Windows Scheduled Task (Logon)".to_string(),
                WIN_SERVER_TASK_NAME.to_string(),
                Some(
                    "Starts automatically in the background when you sign in. Run 'guard-server service install' as Administrator to upgrade to a boot-time Windows Service."
                        .to_string(),
                ),
            )
        } else if elevated {
            (
                false,
                "Windows Service (LocalSystem)".to_string(),
                WIN_SERVER_SERVICE_NAME.to_string(),
                Some("Running elevated: enabling persistence will install a boot-time Windows Service.".to_string()),
            )
        } else {
            (
                false,
                "Windows Scheduled Task (Logon)".to_string(),
                WIN_SERVER_TASK_NAME.to_string(),
                Some("Enabling persistence here installs a hidden Logon Scheduled Task. Run 'guard-server service install' as Administrator for a boot-time Windows Service.".to_string()),
            )
        };

        return ServerPersistenceStatus {
            installed,
            running_as_service: spec.running_as_service
                || tether_core::win_service::is_running_as_system(),
            mechanism,
            service_or_task_name: name,
            executable_path: exe_str,
            data_dir: data_str,
            can_install_system_service: elevated,
            note,
        };
    }

    #[cfg(target_os = "macos")]
    {
        let root = is_unix_root();
        let sys_plist =
            PathBuf::from("/Library/LaunchDaemons").join(format!("{}.plist", MACOS_SERVER_LABEL));
        let user_plist = PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", MACOS_SERVER_LABEL));
        let (installed, mechanism) = if sys_plist.exists() {
            (true, "macOS LaunchDaemon".to_string())
        } else if user_plist.exists() {
            (true, "macOS LaunchAgent".to_string())
        } else if root {
            (false, "macOS LaunchDaemon".to_string())
        } else {
            (false, "macOS LaunchAgent".to_string())
        };
        return ServerPersistenceStatus {
            installed,
            running_as_service: spec.running_as_service,
            mechanism,
            service_or_task_name: MACOS_SERVER_LABEL.to_string(),
            executable_path: exe_str,
            data_dir: data_str,
            can_install_system_service: root,
            note: Some(if root {
                "Starts automatically at boot via LaunchDaemon.".to_string()
            } else {
                "Starts automatically on login via LaunchAgent (run as root for a boot-time LaunchDaemon)."
                    .to_string()
            }),
        };
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let root = is_unix_root();
        let sys_unit = PathBuf::from("/etc/systemd/system").join(LINUX_SERVER_UNIT_NAME);
        let user_unit = PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".config/systemd/user")
            .join(LINUX_SERVER_UNIT_NAME);
        let (installed, mechanism) = if sys_unit.exists() {
            (true, "systemd (system)".to_string())
        } else if user_unit.exists() {
            (true, "systemd (user)".to_string())
        } else if has_unix_cron_fallback() {
            (true, "cron (@reboot)".to_string())
        } else if root {
            (false, "systemd (system)".to_string())
        } else {
            (false, "systemd (user)".to_string())
        };
        return ServerPersistenceStatus {
            installed,
            running_as_service: spec.running_as_service,
            mechanism,
            service_or_task_name: LINUX_SERVER_UNIT_NAME.to_string(),
            executable_path: exe_str,
            data_dir: data_str,
            can_install_system_service: root,
            note: Some(if root {
                "Starts automatically at boot via systemd system service.".to_string()
            } else {
                "Starts automatically via systemd user service (or @reboot cron fallback). Run as root for a system-wide boot service."
                    .to_string()
            }),
        };
    }
}

/// Install auto-start persistence for `guard-server`.
/// When `start_now` is `false` (called from the live Web UI), registers boot/logon persistence
/// without restarting over the currently bound HTTP/tunnel sockets.
pub fn install(spec: &ServerRuntimeSpec, start_now: bool) -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed to locate guard-server executable: {}", e))?;
    let work_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| abs_path(&spec.data_dir));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let elevated = tether_core::win_service::is_elevated()
            || tether_core::win_service::is_running_as_system();
        if elevated {
            // Remove any older logon task to avoid duplicate server launches.
            let _ = Command::new("schtasks.exe")
                .args(["/Delete", "/F", "/TN", WIN_SERVER_TASK_NAME])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let pf =
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
            let target_bin = PathBuf::from(pf)
                .join("TetherGuard")
                .join("guard-server.exe");
            let svc_spec = tether_core::win_service::ServiceSpec::new(
                WIN_SERVER_SERVICE_NAME,
                "TetherGuard Parent Control Plane Server",
                "TetherGuard self-contained parental control server, embedded web dashboard, and mTLS 1.3 tunnel.",
                "TetherGuard",
                target_bin,
            )
            .with_extra_args(build_server_args_vec(spec, false))
            .with_start_on_install(start_now);
            return tether_core::win_service::install_windows_service_spec(&svc_spec);
        }

        // Non-elevated: install hidden Windows Logon Scheduled Task.
        std::fs::create_dir_all(&spec.data_dir)
            .map_err(|e| format!("Failed to create data_dir: {}", e))?;
        let xml = build_windows_server_task_xml(&exe, spec, &work_dir);
        let xml_path = spec.data_dir.join("server-task.xml");
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for u in xml.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&xml_path, utf16)
            .map_err(|e| format!("Failed to write task XML: {}", e))?;
        let out = Command::new("schtasks.exe")
            .args([
                "/Create",
                "/F",
                "/TN",
                WIN_SERVER_TASK_NAME,
                "/XML",
                &xml_path.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to run schtasks.exe: {}", e))?;
        let _ = std::fs::remove_file(&xml_path);
        if !out.status.success() {
            return Err(format!(
                "schtasks /Create failed: {} {}",
                String::from_utf8_lossy(&out.stderr).trim(),
                String::from_utf8_lossy(&out.stdout).trim()
            ));
        }
        if start_now {
            let _ = Command::new("schtasks.exe")
                .args(["/Run", "/TN", WIN_SERVER_TASK_NAME])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
        return Ok(format!(
            "Enabled auto-start persistence via Windows Scheduled Task '{}' ({})",
            WIN_SERVER_TASK_NAME,
            exe.display()
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let root = is_unix_root();
        let plist_dir = if root {
            PathBuf::from("/Library/LaunchDaemons")
        } else {
            let home = std::env::var("HOME")
                .map_err(|_| "HOME environment variable is not set".to_string())?;
            PathBuf::from(home).join("Library/LaunchAgents")
        };
        std::fs::create_dir_all(&plist_dir)
            .map_err(|e| format!("Failed to create '{}': {}", plist_dir.display(), e))?;
        let plist_path = plist_dir.join(format!("{}.plist", MACOS_SERVER_LABEL));
        let content = build_macos_server_plist(&exe, spec, &work_dir);
        std::fs::write(&plist_path, content)
            .map_err(|e| format!("Failed to write '{}': {}", plist_path.display(), e))?;

        if start_now {
            let domain = if root {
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
            let _ = Command::new("launchctl")
                .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
                .output();
        }
        return Ok(format!(
            "Enabled auto-start persistence via macOS {} ({})",
            if root { "LaunchDaemon" } else { "LaunchAgent" },
            plist_path.display()
        ));
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let root = is_unix_root();
        let unit_dir = if root {
            PathBuf::from("/etc/systemd/system")
        } else {
            let home = std::env::var("HOME")
                .map_err(|_| "HOME environment variable is not set".to_string())?;
            PathBuf::from(home).join(".config/systemd/user")
        };
        let unit_path = unit_dir.join(LINUX_SERVER_UNIT_NAME);
        let unit_content = build_linux_server_systemd_unit(&exe, spec, &work_dir, root);

        let mut systemd_ok = false;
        if std::fs::create_dir_all(&unit_dir).is_ok()
            && std::fs::write(&unit_path, &unit_content).is_ok()
        {
            let mut reload = Command::new("systemctl");
            let mut enable = Command::new("systemctl");
            if !root {
                reload.arg("--user");
                enable.arg("--user");
            }
            let _ = reload.arg("daemon-reload").output();
            let enable_args: &[&str] = if start_now {
                &["enable", "--now", LINUX_SERVER_UNIT_NAME]
            } else {
                &["enable", LINUX_SERVER_UNIT_NAME]
            };
            if let Ok(out) = enable.args(enable_args).output() {
                systemd_ok = out.status.success();
            }
        }

        if systemd_ok {
            return Ok(format!(
                "Enabled auto-start persistence via systemd {} service '{}'",
                if root { "system" } else { "user" },
                LINUX_SERVER_UNIT_NAME
            ));
        }

        let cron_line = format!(
            "@reboot \"{}\" {} # tetherguard-server",
            exe.display(),
            build_server_args_str(spec, false)
        );
        install_unix_cron_fallback(&cron_line);
        Ok(format!(
            "Enabled auto-start persistence via @reboot cron entry ({})",
            exe.display()
        ))
    }
}

/// Remove auto-start persistence for `guard-server`.
pub fn uninstall(_spec: &ServerRuntimeSpec) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", WIN_SERVER_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if tether_core::win_service::is_service_installed_by_name(WIN_SERVER_SERVICE_NAME) {
            if tether_core::win_service::is_elevated()
                || tether_core::win_service::is_running_as_system()
            {
                let pf = std::env::var("ProgramFiles")
                    .unwrap_or_else(|_| r"C:\Program Files".to_string());
                let target_bin = PathBuf::from(pf)
                    .join("TetherGuard")
                    .join("guard-server.exe");
                tether_core::win_service::uninstall_windows_service_at(
                    WIN_SERVER_SERVICE_NAME,
                    &target_bin,
                    false,
                );
            } else {
                return Err(
                    "TetherGuardServer is installed as a Windows Service; run 'guard-server service uninstall' as Administrator to remove it."
                        .to_string(),
                );
            }
        }
        return Ok("Disabled TetherGuard server auto-start persistence.".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let root = is_unix_root();
        let plist_path = if root {
            PathBuf::from("/Library/LaunchDaemons").join(format!("{}.plist", MACOS_SERVER_LABEL))
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", MACOS_SERVER_LABEL))
        };
        let domain = if root {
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
        return Ok("Disabled macOS launchd server persistence.".to_string());
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let root = is_unix_root();
        let mut disable = Command::new("systemctl");
        if !root {
            disable.arg("--user");
        }
        let _ = disable.args(["disable", LINUX_SERVER_UNIT_NAME]).output();
        let unit_path = if root {
            PathBuf::from("/etc/systemd/system").join(LINUX_SERVER_UNIT_NAME)
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join(".config/systemd/user")
                .join(LINUX_SERVER_UNIT_NAME)
        };
        let _ = std::fs::remove_file(&unit_path);
        let mut reload = Command::new("systemctl");
        if !root {
            reload.arg("--user");
        }
        let _ = reload.arg("daemon-reload").output();
        remove_unix_cron_fallback();
        Ok("Disabled Linux server auto-start persistence.".to_string())
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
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
        .filter(|l| !l.contains("# tetherguard-server"))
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

#[cfg(all(not(windows), not(target_os = "macos")))]
fn remove_unix_cron_fallback() {
    let existing = match Command::new("crontab").arg("-l").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return,
    };
    let filtered: Vec<&str> = existing
        .lines()
        .filter(|l| !l.contains("# tetherguard-server"))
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

#[cfg(all(not(windows), not(target_os = "macos")))]
fn has_unix_cron_fallback() -> bool {
    Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("# tetherguard-server"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> ServerRuntimeSpec {
        ServerRuntimeSpec {
            config_path: Some(PathBuf::from(r"/etc/tetherguard/config.toml")),
            data_dir: PathBuf::from(r"/var/lib/tetherguard server"),
            http_bind: "0.0.0.0:443".to_string(),
            tunnel_bind: "0.0.0.0:9443".to_string(),
            extra_args: vec!["--http-redirect-port".to_string(), "80".to_string()],
            running_as_service: false,
        }
    }

    #[test]
    fn builds_quoted_server_args_and_os_descriptors() {
        let spec = sample_spec();
        let args = build_server_args_str(&spec, true);
        assert!(args.contains("--background"));
        assert!(args.contains("--config"));
        assert!(args.contains("--http-bind 0.0.0.0:443"));
        assert!(args.contains("--tunnel-bind 0.0.0.0:9443"));
        assert!(args.contains("--http-redirect-port 80"));

        let xml = build_windows_server_task_xml(
            Path::new(r"C:\TetherGuard & Co\guard-server.exe"),
            &spec,
            Path::new(r"C:\TetherGuard & Co"),
        );
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("--background"));

        let unit = build_linux_server_systemd_unit(
            Path::new("/usr/local/bin/guard-server"),
            &spec,
            Path::new("/var/lib/tetherguard"),
            true,
        );
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("Restart=always"));
        assert!(!unit.contains("--background"));

        let plist = build_macos_server_plist(
            Path::new("/usr/local/bin/guard-server"),
            &spec,
            Path::new("/var/lib/tetherguard"),
        );
        assert!(plist.contains("<string>com.tetherguard.server</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }
}
